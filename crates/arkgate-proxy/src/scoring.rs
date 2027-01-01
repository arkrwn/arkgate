//! Combined scoring of a client in the proxy. Experimental.
//!
//! **Nothing here adds time before an answer, except one lookup.**
//!
//! - [`Scoring::gate`] runs in `inspect`, before the request is forwarded
//!   or its body is read, and only in the mode `enforce`. It costs one
//!   keyed hash of at most 9 bytes (SipHash, about 20 ns), one load of an
//!   `ArcSwap`, one atomic load of a board entry and two comparisons. It
//!   takes no lock, allocates nothing for a request that is let through
//!   and cannot fail. A request that a stage stops allocates its decision,
//!   as any local answer does.
//! - [`Scoring::observe`] runs in `logging`, after the answer was written.
//!   It costs one lock of one of 64 shards for an update of fixed size,
//!   without I/O and without an allocation under the lock.
//!
//! **Three kinds of client.** The address is always scored. With
//! `network` in the block its `/24` or `/48` has a score too, and with
//! `subject` the subject of a token that the route verified. Each is one
//! more lock after the answer, taken one after the other. Before the answer
//! a request with a subject costs one more hash of the subject and one more
//! atomic load, in [`Scoring::gate_subject`]. A network is never looked up
//! before the answer: its stage holds an address only once that address had
//! an input itself, and that hold is written for the address.
//!
//! **Campaigns.** With `campaign` in the block a request has a
//! signature, a keyed hash of what its program looks like, see
//! [`Scoring::signature`]: one more hash before the answer, of at most 560
//! bytes. After the answer the request is counted for its signature, one
//! more lock of a shard of a table of fixed size, and a request with an
//! input whose signature is a campaign gets the input `campaign` too.
//!
//! **Rhythm.** With `rhythm` in the block every request is
//! counted for the pace of its client, in a table of fixed size of
//! [`arkgate_behavior::rhythm`]. A request with another input whose client
//! sends one request at a time, with pauses to think between them, gets
//! the input `rhythm` too.
//!
//! **Work.** A stage with `challenge` asks its client for a
//! proof of work, see [`crate::work`]. A request with the proof goes on
//! and is scored as any other. One without gets the status of the stage
//! and the token to work on, and counts as a request that the stage held.
//!
//! **The ladder.** A stage does one of five things to the
//! requests of a client that it holds: it records, it slows, it answers
//! with what the operator wrote, it diverts, or it blocks. A request that
//! a stage slows waits and then goes on, see [`Scoring::slow`] and
//! [`crate::slow`], and it is evaluated and scored as any other.
//!
//! **Failure.** Nothing here can fail a request. A panic is caught and
//! counted, a lock that a panic poisoned leaves its shard unscored.

use crate::{AuditRecord, given::GivenRecord, metrics::Metrics};
use arc_swap::ArcSwapOption;
use arkgate_behavior::{
    Tick, campaign,
    combined::{Board, INPUTS, Inputs, Keyer, Outcome, Plan, StagePlan, Table},
    rhythm,
};
use arkgate_engine::{
    Action, CompiledPolicy, Decision, Mode,
    ir::Ingress,
    scoring::{Scoring as Block, ScoringAction, ScoringCampaign, ScoringInputId},
};
use prometheus::{Histogram, HistogramOpts, IntCounterVec, IntGauge, Opts};
use serde::Serialize;
use std::{
    net::IpAddr,
    num::NonZeroU32,
    panic::{AssertUnwindSafe, catch_unwind},
    sync::Arc,
};

/// The `scoring` field of an audit record. Every text is a fixed name of
/// the code or a reason code of the policy. No address, subject, path or
/// hash is in it, and it serializes to at most 1,200 bytes without the
/// scores of its network and of its subject.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ScoringRecord {
    /// `shadow` or `enforce`.
    pub mode: &'static str,
    /// The score of the client after this request. Absent on a request that
    /// a stage stopped: the board holds the stage and no score.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub score: Option<u16>,
    /// The stage of the client, 0 for none.
    pub stage: u8,
    /// `detect`, `slow`, `respond`, `divert` or `block`, for a stage above 0.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// The inputs of this request.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub inputs: Vec<&'static str>,
    /// The inputs that fed the score since it was last zero.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub fed: Vec<&'static str>,
    /// This request was refused, answered or diverted by a stage.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub enforced: bool,
    /// Whose stage refused or diverted it, when it was not the one of the
    /// address: `subject`, or `network` for an address that had an input
    /// while its network was in the stage.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub by: Option<&'static str>,
    /// The address of this request is held by a stage, and the request went
    /// on because no stage holds its subject.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub spared: bool,
    /// The score of the subject of the token of this request.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject: Option<ScoringOther>,
    /// The score of the network of the address.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub network: Option<ScoringOther>,
    /// What the campaign of this request looked like, when the
    /// request got the input `campaign`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub campaign: Option<CampaignRecord>,
    /// What the rhythm of the client looked like, when the
    /// request got the input `rhythm`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rhythm: Option<RhythmRecord>,
    /// The milliseconds that a stage held this request before it went on,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub slowed_ms: Option<u32>,
    /// What a stage that slows asks of this request, until the request has
    /// waited. Not written.
    #[serde(skip)]
    pub slow: Option<Slowing>,
    /// What became of the work that a stage asked of this request: `passed` for a request with the proof, which went on. The
    /// others were answered with the token: `asked` without a proof, and
    /// `weak`, `expired` or `invalid` with one that was not taken.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub worked: Option<&'static str>,
    /// What a stage that asks for work asks of this request, until its
    /// proof was read. Not written.
    #[serde(skip)]
    pub work: Option<Working>,
}

/// The work that a stage asks of a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Working {
    pub bits: u8,
    pub valid_secs: u32,
    pub status: u16,
}

/// The headers of an answer that asks for work, beside its body.
pub type AnswerHeaders = Vec<(&'static str, String)>;

/// The wait that a stage asks of a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Slowing {
    pub delay_ms: u32,
    pub jitter_ms: u32,
}

/// The rhythm of the client of a request. Nothing in it names
/// a client.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct RhythmRecord {
    /// The pauses in a row, at most 1023.
    pub run: u16,
    /// Those of them that differed from the one before.
    pub varied: u16,
    /// The pause before this request, in milliseconds, at most 600,000.
    pub pause_ms: u32,
}

/// The campaign that a request was of: numbers of the clients
/// with its signature within the window. Nothing in it names a client or
/// says what the signature is made of.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct CampaignRecord {
    /// About this many different addresses, at most 250.
    pub clients: u16,
    /// Their requests with an input of the score.
    pub samples: u32,
    /// The part of all their requests that those are, in percent.
    pub share: u8,
}

/// The score of the subject or of the network of a request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ScoringOther {
    pub score: u16,
    /// 0 for none.
    pub stage: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// The signals of the behavior block that fired for it at this request.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub inputs: Vec<&'static str>,
}

impl ScoringRecord {
    /// The record of a request that only says that it was spared.
    const fn spared(mode: &'static str) -> Self {
        Self {
            mode,
            score: None,
            stage: 0,
            action: None,
            reason: None,
            inputs: Vec::new(),
            fed: Vec::new(),
            enforced: false,
            by: None,
            spared: true,
            subject: None,
            network: None,
            campaign: None,
            rhythm: None,
            slowed_ms: None,
            slow: None,
            worked: None,
            work: None,
        }
    }
}

fn mode_name(mode: Mode) -> &'static str {
    match mode {
        Mode::Enforce => "enforce",
        Mode::Shadow => "shadow",
    }
}

const fn action_name(action: &ScoringAction) -> &'static str {
    action.name()
}

fn names(mask: Inputs) -> Vec<&'static str> {
    ScoringInputId::ALL
        .into_iter()
        .enumerate()
        .filter(|(index, _)| mask & (1 << index) != 0)
        .map(|(_, id)| id.name())
        .collect()
}

/// The values that the table reads, from the compiled block.
fn plan_of(block: &Block) -> Plan {
    let mut weights = [0u8; INPUTS];
    for input in &block.inputs {
        if let Some(slot) = weights.get_mut(input.id as usize) {
            *slot = input.weight;
        }
    }
    let stages = block
        .stages
        .iter()
        .map(|stage| StagePlan {
            enter: stage.enter,
            leave: stage.leave,
            enforces: stage.action.enforces(),
            hold: stage
                .action
                .hold_ticks()
                .unwrap_or(arkgate_behavior::combined::MAX_HOLD),
        })
        .collect();
    Plan {
        half_life: NonZeroU32::new(block.half_life_ticks).unwrap_or(NonZeroU32::MIN),
        weights,
        stages,
    }
}

/// Whether the address is in the peer range of a trusted ingress.
fn is_ingress(trust: &[Ingress], address: IpAddr) -> bool {
    trust
        .iter()
        .any(|ingress| ingress.peer_cidrs.iter().any(|net| net.contains(&address)))
}

/// The inputs of a finished request for the score of its address, one bit
/// each in the order of [`ScoringInputId`]. They are read from what the
/// request path already decided. Nothing is parsed again.
pub fn inputs_of(event: &AuditRecord, rate_limited: bool) -> Inputs {
    inputs_for(event, rate_limited, "ip")
}

/// The bits of the inputs that are a signal of the behavior block.
fn signal_bits() -> Inputs {
    let signal = |(index, id): (usize, ScoringInputId)| id.behavior_signal().then_some(1 << index);
    let all = ScoringInputId::ALL.into_iter().enumerate();
    all.filter_map(signal).sum()
}

/// As [`inputs_of`] for the client of the kind `entity`: `ip`, `network` or
/// `subject`. What the request did is an input for each of them, and a
/// signal of the behavior block is an input for the kind that it fired for.
pub fn inputs_for(event: &AuditRecord, rate_limited: bool, entity: &str) -> Inputs {
    let stopped = matches!(event.decision, "block" | "respond");
    let reason = |name: &str| event.reasons.iter().any(|r| r == name);
    let crs = stopped && reason(arkgate_engine::eval::REASON_CRS_SCORE);
    // A trap, in either mode: what the request touched is the
    // same whether it was answered or only recorded. The reason says which
    // kind, and no rule of the policy can give such a reason.
    let trapped = |name: &str| {
        let named = |r: &String| r == name;
        event.reasons.iter().any(named) || event.shadow_reasons.iter().any(named)
    };
    let canary = trapped("TRAP_CREDENTIAL");
    let lure = trapped(crate::lure::REASON);
    let prefix = arkgate_policy::compile::traps::REASON_PREFIX;
    let touched = |r: &String| r.starts_with(prefix);
    let any = event.reasons.iter().any(touched) || event.shadow_reasons.iter().any(touched);
    let trap = any && !canary && !lure;
    // A trap that stopped the request is no rule of the policy.
    let by_trap = event.reasons.iter().any(touched);
    let rule = stopped && !crs && !rate_limited && !by_trap && !event.matched.is_empty();
    // A step that was refused because the store is away says nothing about
    // the client.
    let flow = event
        .flow
        .as_ref()
        .is_some_and(|f| f.verdict == "reject" && f.cause != Some(crate::flow::CAUSE_STORE));
    let mut mask: Inputs = 0;
    let mut set = |id: ScoringInputId, on: bool| {
        if on {
            mask |= 1 << id as usize;
        }
    };
    set(ScoringInputId::RuleBlock, rule);
    set(ScoringInputId::CrsBlock, crs);
    set(ScoringInputId::RateLimited, rate_limited);
    set(ScoringInputId::FlowRefused, flow);
    // What kind of refusal it was. `expired`, `shape`, `too-late`
    // and `locked` have no input of their own: a person who comes back late
    // and a policy that changed cause them.
    let cause = event.flow.as_ref().filter(|_| flow).and_then(|f| f.cause);
    let kind = match cause {
        Some("forged" | "actor") => Some(ScoringInputId::FlowForged),
        Some("out-of-sequence" | "no-journey") => Some(ScoringInputId::FlowSkipped),
        Some("repeated" | "ended" | "exhausted") => Some(ScoringInputId::FlowReplayed),
        Some("too-early") => Some(ScoringInputId::FlowRushed),
        Some("mismatch") => Some(ScoringInputId::FlowTampered),
        Some("outside") => Some(ScoringInputId::FlowOutside),
        _ => None,
    };
    if let Some(kind) = kind {
        set(kind, true);
    }
    set(ScoringInputId::Trap, trap);
    set(ScoringInputId::Canary, canary);
    set(ScoringInputId::Lure, lure);
    set(ScoringInputId::Honeypot, event.decision == "divert");
    set(ScoringInputId::StrictHttp, reason("INVALID_HTTP"));
    // What the request said it was.
    let false_agent = event.agent.as_ref().is_some_and(|agent| agent.is_false());
    set(ScoringInputId::FalseAgent, false_agent);
    // A request for an object that the application gave to another client
    // or to nobody, the first time that the client asks for it.
    let asked = |verdict| {
        let given = event.given.as_ref();
        given.is_some_and(|given| given.counts_as(verdict))
    };
    let (foreign, ungiven) = (GivenRecord::FOREIGN, GivenRecord::UNGIVEN);
    set(ScoringInputId::ObjectForeign, asked(foreign));
    set(ScoringInputId::ObjectUngiven, asked(ungiven));
    // What the connection of the request looks like: a shape
    // that the policy lists, and a session that left the program that it
    // began in, the first time that it does. That a request is no
    // browser is added on top of another input, in `observe_as`.
    let shape = event.shape.as_ref();
    set(
        ScoringInputId::ShapeListed,
        shape.is_some_and(|shape| shape.listed()),
    );
    set(
        ScoringInputId::ShapeChanged,
        shape.is_some_and(|shape| shape.fresh),
    );
    // What the request had a model read and what came back.
    let prompt = event.prompt.as_ref();
    let found = |is: fn(&crate::prompt::PromptRecord) -> bool| prompt.is_some_and(is);
    set(ScoringInputId::PromptInjected, found(|p| p.injected()));
    set(ScoringInputId::PromptVaried, found(|p| p.varied()));
    set(ScoringInputId::PromptOver, found(|p| p.over()));
    set(ScoringInputId::PromptLeaked, found(|p| p.leaked()));
    if let Some(behavior) = &event.behavior {
        for signal in behavior.fired(entity) {
            // A signal of the behavior block is an input under its own name.
            let named = ScoringInputId::named(signal.id);
            if let Some(id) = named.filter(|id| id.behavior_signal()) {
                set(id, true);
            }
        }
    }
    mask
}

/// What else a finished request has for combined scoring.
#[derive(Clone, Copy, Debug, Default)]
pub struct Also<'a> {
    /// The signature of the request, from
    /// [`Scoring::signature`]. Zero is none.
    pub signature: u64,
    /// The bytes that name the subject of the token that the route
    /// verified.
    pub subject: Option<&'a [u8]>,
    /// The signals of the behavior block that the request was a failure
    /// sample of in the cell of its network, by name.
    pub samples: &'a [&'static str],
    /// When the request began and when its answer ended, in
    /// milliseconds of one clock that does not go back. Without it the
    /// request is not counted for the rhythm of its client.
    pub span: Option<(u64, u64)>,
}

/// What a request is for the scores of its clients: what a
/// replica counts for a request of its own and for one that another
/// replica tells of.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Scored {
    /// The keys of the address, of its network and of the subject. Zero is
    /// none.
    pub keys: [u64; 3],
    /// The inputs of the request for each of the three.
    pub inputs: [Inputs; 3],
    /// The inputs whose signals the request was a failure sample of in the
    /// cell of its network.
    pub again: Inputs,
}

/// What a request did to the scores of its clients.
struct Applied {
    network: Option<Outcome>,
    outcome: Outcome,
    subject: Option<Outcome>,
}

/// The inputs of the signals of `mask`, which has one bit for each signal
/// in the order of the behavior block.
pub fn inputs_of_signals(mask: u16) -> Inputs {
    let named = crate::behavior::SIGNALS.into_iter().enumerate();
    let bit = |(at, name): (usize, &str)| {
        let id = ScoringInputId::named(name).filter(|_| mask & (1 << at) != 0)?;
        Some((1 as Inputs) << id as usize)
    };
    named.filter_map(bit).fold(0, |bits, bit| bits | bit)
}

/// The inputs that are no signal of the behavior block: what a replica
/// tells the others of a request when each of them counts the signals
/// itself.
pub fn without_signals(inputs: Inputs) -> Inputs {
    inputs & !signal_bits()
}

/// The bits of the inputs with these names.
fn bits_of(names: &[&'static str]) -> Inputs {
    let bit = |name: &&str| ScoringInputId::named(name).map(|id| (1 as Inputs) << id as usize);
    names.iter().filter_map(bit).fold(0, |mask, bit| mask | bit)
}

struct State {
    plan: Plan,
    /// Shared by the states of two policies that differ only in the length
    /// of a hold.
    table: Arc<Table>,
    board: Arc<Board>,
    /// The signatures, when the block has `campaign`.
    campaigns: Option<Campaigns>,
    /// The pace of the clients, when the block has `rhythm`.
    rhythms: Option<Rhythms>,
}

/// The table of signatures and the test of the policy.
#[derive(Clone)]
struct Campaigns {
    test: campaign::Test,
    /// Shared by the states of two policies with the same test.
    table: Arc<campaign::Table>,
}

/// The test of a rhythm and what was counted for it.
#[derive(Clone)]
struct Rhythms {
    test: rhythm::Test,
    table: Arc<rhythm::Table>,
}

/// The bits of the inputs that make no request one of a campaign or one
/// that a rhythm adds to: the inputs that are given on top of another, and
/// a limit.
const NOT_OF_A_CAMPAIGN: Inputs = 1 << ScoringInputId::Campaign as usize
    | 1 << ScoringInputId::Persistence as usize
    | 1 << ScoringInputId::FalseBrowser as usize
    | 1 << ScoringInputId::Rhythm as usize
    | 1 << ScoringCampaign::NOT_COUNTED as usize;

/// The request headers whose order is part of a signature: those that a
/// program sends with every request, whatever the request is for. A cookie,
/// a body, a token and where a request came from change between two
/// requests of one program and are left out. At most 31, for the bytes of
/// [`Scoring::signature`].
const PROGRAM_HEADERS: [&str; 19] = [
    "host",
    "connection",
    "user-agent",
    "accept",
    "accept-encoding",
    "accept-language",
    "cache-control",
    "pragma",
    "upgrade-insecure-requests",
    "dnt",
    "te",
    "priority",
    "sec-fetch-site",
    "sec-fetch-mode",
    "sec-fetch-dest",
    "sec-fetch-user",
    "sec-ch-ua",
    "sec-ch-ua-mobile",
    "sec-ch-ua-platform",
];

/// The headers whose value is part of a signature, with the most bytes of
/// each: what a program says of itself and of what it reads.
const PROGRAM_VALUES: [(&str, usize); 4] = [
    ("user-agent", 256),
    ("accept", 128),
    ("accept-language", 64),
    ("accept-encoding", 64),
];

/// The most bytes that a signature is hashed from: the version, the order
/// of the headers with its length, and each value with its length.
const SIGNATURE_BYTES: usize = 2 + 32 + 4 * 2 + 256 + 128 + 64 + 64;
/// A signature with the two shapes of its connection.
const SHAPED_BYTES: usize = 3 * 8;
const _: () = assert!(PROGRAM_HEADERS.len() < 32);
const _: () = assert!(SIGNATURE_BYTES <= 560);

/// The metrics of the layer. No label is an address, an account or a path.
struct Counters {
    inputs: IntCounterVec,
    stages: IntCounterVec,
    enforced: IntCounterVec,
    requests: IntCounterVec,
    table: IntCounterVec,
    score: Histogram,
    slots: IntGauge,
    signatures: IntGauge,
    rhythms: IntGauge,
    slowed: IntCounterVec,
    waiting: IntGauge,
    worked: IntCounterVec,
}

impl Counters {
    fn new(metrics: &Metrics) -> prometheus::Result<Self> {
        let inputs = IntCounterVec::new(
            Opts::new("arkgate_scoring_inputs_total", "Requests that had an input"),
            &["input"],
        )?;
        let stages = IntCounterVec::new(
            Opts::new(
                "arkgate_scoring_stages_total",
                "Clients that entered a stage, by kind: ip, network or subject",
            ),
            &["stage", "action", "mode", "kind"],
        )?;
        let enforced = IntCounterVec::new(
            Opts::new(
                "arkgate_scoring_enforced_total",
                "Requests that a stage refused or diverted, by whose stage: ip, network or subject",
            ),
            &["action", "by"],
        )?;
        let requests = IntCounterVec::new(
            Opts::new(
                "arkgate_scoring_requests_total",
                "Scored requests by the stage of their client after them",
            ),
            &["stage"],
        )?;
        let table = IntCounterVec::new(
            Opts::new(
                "arkgate_scoring_table_total",
                "Events of the table: evicted, refused, lock and panic",
            ),
            &["event"],
        )?;
        let score = Histogram::with_opts(
            HistogramOpts::new(
                "arkgate_scoring_score",
                "The score of a client after one of its requests",
            )
            .buckets(vec![
                0.0, 25.0, 50.0, 100.0, 200.0, 400.0, 600.0, 800.0, 1000.0,
            ]),
        )?;
        let slots = IntGauge::new("arkgate_scoring_slots", "Slots of the table in use")?;
        let signatures = IntGauge::new(
            "arkgate_scoring_signatures",
            "Signatures that the table of campaigns holds",
        )?;
        metrics.register(Box::new(signatures.clone()))?;
        let rhythms = IntGauge::new(
            "arkgate_scoring_rhythms",
            "Clients that the table of rhythms holds",
        )?;
        metrics.register(Box::new(rhythms.clone()))?;
        let slowed = IntCounterVec::new(
            Opts::new(
                "arkgate_scoring_slowed_total",
                "Requests of a stage that slows: waited, or refused because the places of the client or of the process were full",
            ),
            &["event"],
        )?;
        metrics.register(Box::new(slowed.clone()))?;
        let waiting = IntGauge::new(
            "arkgate_scoring_waiting",
            "Requests that a stage holds now before they go on",
        )?;
        metrics.register(Box::new(waiting.clone()))?;
        let worked = IntCounterVec::new(
            Opts::new(
                "arkgate_scoring_work_total",
                "Requests of a stage that asks for work: passed with a proof, asked without one, or with one that was weak, expired or invalid",
            ),
            &["event"],
        )?;
        metrics.register(Box::new(worked.clone()))?;
        for metric in [&inputs, &stages, &enforced, &requests, &table] {
            metrics.register(Box::new(metric.clone()))?;
        }
        metrics.register(Box::new(score.clone()))?;
        metrics.register(Box::new(slots.clone()))?;
        Ok(Self {
            inputs,
            stages,
            enforced,
            requests,
            table,
            score,
            slots,
            signatures,
            rhythms,
            slowed,
            waiting,
            worked,
        })
    }
}

/// What a test runs just before a thread writes the board.
#[cfg(test)]
type BoardHook = Arc<dyn Fn(Tick) + Send + Sync>;

/// The state of the layer in one process.
pub struct Scoring {
    keyer: Keyer,
    cells: u32,
    /// The proxies that run this policy, for a test of a campaign that
    /// each of them counts alone.
    replicas: u32,
    state: ArcSwapOption<State>,
    counters: Counters,
    /// A test stops a thread just before it writes the board.
    #[cfg(test)]
    before_board: std::sync::Mutex<Option<BoardHook>>,
}

impl Scoring {
    pub fn new(cells: u32, metrics: &Metrics) -> prometheus::Result<Self> {
        Self::keyed(cells, metrics, Keyer::new())
    }

    /// As [`Scoring::new`] for a process whose replicas share their
    /// scores: `key` is the one that all of them hash with, so a
    /// client has the same key on each.
    pub fn shared(cells: u32, metrics: &Metrics, key: [u8; 16]) -> prometheus::Result<Self> {
        Self::keyed(cells, metrics, Keyer::shared(key))
    }

    fn keyed(cells: u32, metrics: &Metrics, keyer: Keyer) -> prometheus::Result<Self> {
        Ok(Self {
            keyer,
            cells,
            replicas: 1,
            state: ArcSwapOption::empty(),
            counters: Counters::new(metrics)?,
            #[cfg(test)]
            before_board: std::sync::Mutex::new(None),
        })
    }

    /// Says how many proxies run the policy, from the process file. With
    /// `scope "global"` each of them counts a campaign from the part of
    /// the requests that it sees, and tests for that part.
    pub fn with_replicas(mut self, replicas: u32) -> Self {
        self.replicas = replicas.max(1);
        self
    }

    /// The signature of a request: a keyed hash of what the
    /// program that sent it looks like. It is made of the version of HTTP,
    /// the order in which the request has the headers of
    /// [`PROGRAM_HEADERS`], and the values of [`PROGRAM_VALUES`]. Nothing
    /// of it is kept but the hash, and the address is no part of it.
    ///
    /// Call it before anything changes the headers of the request. One
    /// SipHash of at most [`SIGNATURE_BYTES`] bytes from a buffer on the
    /// stack, without an allocation. Never zero.
    pub fn signature(&self, request: &pingora::http::RequestHeader) -> u64 {
        let mut bytes = [0u8; SIGNATURE_BYTES];
        let mut used = 0;
        let mut put = |part: &[u8]| {
            let room = bytes.len() - used;
            let part = &part[..part.len().min(room)];
            bytes[used..used + part.len()].copy_from_slice(part);
            used += part.len();
        };
        let version = match request.version {
            pingora::http::Version::HTTP_2 => 2,
            pingora::http::Version::HTTP_11 => 1,
            pingora::http::Version::HTTP_3 => 3,
            _ => 0,
        };
        put(&[version]);
        // The order of the headers, one byte for each that is known. A
        // name is there once, however many values it has.
        let mut order = [0u8; 32];
        let mut known = 0;
        for name in request.headers.keys() {
            let at = PROGRAM_HEADERS.iter().position(|one| *one == name.as_str());
            if let (Some(at), Some(slot)) = (at, order.get_mut(known)) {
                *slot = at as u8;
                known += 1;
            }
        }
        put(&[known as u8]);
        put(&order[..known]);
        for (name, most) in PROGRAM_VALUES {
            let value = request.headers.get(name).map_or(&[][..], |v| v.as_bytes());
            let value = &value[..value.len().min(most)];
            // The length first, so two values never run into each other.
            put(&(value.len() as u16).to_le_bytes());
            put(value);
        }
        self.keyer.signature(&bytes[..used])
    }

    /// The signature of a request on a connection with these shapes. A program that changes what it writes into its headers keeps
    /// the shapes of its libraries, and two programs that write the same
    /// headers differ in them. Without a shape it is the signature as it
    /// was.
    pub fn shaped(&self, signature: u64, tls: u64, h2: u64) -> u64 {
        if tls == 0 && h2 == 0 {
            return signature;
        }
        let mut bytes = [0u8; SHAPED_BYTES];
        let parts = bytes.as_chunks_mut::<8>().0.iter_mut();
        for (part, value) in parts.zip([signature, tls, h2]) {
            *part = value.to_le_bytes();
        }
        self.keyer.signature(&bytes)
    }

    /// Follows a policy that became active. Without a block there is no
    /// table. A block that differs only in the mode, a reason code, a status,
    /// an upstream name or a hold of a stage keeps every slot. A change of the
    /// length of a hold keeps the scores too. A change of a weight, the
    /// half-life or a threshold starts with an empty table.
    pub fn retain(&self, policy: &CompiledPolicy) {
        let Some(block) = &policy.scoring else {
            self.state.store(None);
            return;
        };
        let plan = plan_of(block);
        // The test of a campaign. With `scope "global"` each proxy counts
        // the part of the requests that it sees, and tests for a part.
        let test = block.campaign.map(|c| {
            let test = campaign::Test::new(c.window_ticks, c.clients, c.min_samples, c.share);
            match block.global {
                true => test.divided(self.replicas),
                false => test,
            }
        });
        let current = self.state.load();
        let old = current.as_ref();
        // The same test keeps what was counted for every signature.
        let kept = old.and_then(|state| state.campaigns.as_ref());
        let campaigns = test.map(|test| match kept {
            Some(kept) if kept.test == test => kept.clone(),
            _ => Campaigns {
                test,
                table: Arc::new(campaign::Table::new()),
            },
        });
        // The test of a rhythm. Each proxy counts the requests that it
        // sees, so with `scope "global"` it asks for its part of a run.
        let pace = block.rhythm.map(|r| {
            let test = rhythm::Test::new(r.run, r.pause_ms, r.idle_ms, r.spread);
            match block.global {
                true => test.divided(self.replicas),
                false => test,
            }
        });
        let kept = old.and_then(|state| state.rhythms.as_ref());
        let rhythms = pace.map(|test| match kept {
            Some(kept) if kept.test == test => kept.clone(),
            _ => Rhythms {
                test,
                table: Arc::new(rhythm::Table::new()),
            },
        });
        let (table, board) = match old {
            Some(state) if state.plan == plan => {
                if state.campaigns.as_ref().map(|kept| kept.test) == test
                    && state.rhythms.as_ref().map(|kept| kept.test) == pace
                {
                    return;
                }
                (state.table.clone(), state.board.clone())
            }
            // Only the length of a hold changed: the scores stay and the
            // new length applies from the next change of stage of a client.
            Some(state) if state.plan.same_but_holds(&plan) => {
                (state.table.clone(), state.board.clone())
            }
            _ => (
                Arc::new(Table::new(self.cells)),
                Arc::new(Board::new(self.cells)),
            ),
        };
        self.state.store(Some(Arc::new(State {
            plan,
            table,
            board,
            campaigns,
            rhythms,
        })));
    }

    /// Whether a table exists, which is whether the policy has the block.
    pub fn active(&self) -> bool {
        self.state.load().is_some()
    }

    /// The slots in use, for the gauge, read once a second.
    pub fn publish(&self) {
        let guard = self.state.load();
        let used = guard.as_ref().map_or(0, |state| state.table.stats().used);
        self.counters.slots.set(used as i64);
        let campaigns = guard.as_ref().and_then(|state| state.campaigns.as_ref());
        let signatures = campaigns.map_or(0, |kept| kept.table.stats().used);
        self.counters.signatures.set(signatures as i64);
        let rhythms = guard.as_ref().and_then(|state| state.rhythms.as_ref());
        let paced = rhythms.map_or(0, |kept| kept.table.stats().used);
        self.counters.rhythms.set(paced as i64);
        self.counters.waiting.set(crate::slow::waiting() as i64);
    }

    /// The decision for a request whose address is held by a stage that
    /// enforces, or `None`. Only in the mode `enforce`. The stage is the one
    /// of the address, or the one of its network: when the address did
    /// again what the network is held for, or for every address of it when
    /// the policy says `whole`.
    pub fn gate(
        &self,
        client: IpAddr,
        block: &Block,
        now: Tick,
        route: Option<String>,
        audit: &mut AuditRecord,
    ) -> Option<Decision> {
        if block.mode != Mode::Enforce {
            return None;
        }
        let guard = self.state.load();
        let state = guard.as_ref()?;
        let (level, by) = self.held(state, block, client, now)?;
        self.refuse(block, level, by, route, audit)
    }

    /// The stage that holds the address, and whose it is when it is not
    /// its own. The address is asked first, and its network only when the
    /// policy holds a network as a whole: one more read of an atomic.
    fn held(
        &self,
        state: &State,
        block: &Block,
        client: IpAddr,
        now: Tick,
    ) -> Option<(u8, Option<&'static str>)> {
        if let Some(held) = state.board.held(self.keyer.key(client), now) {
            return Some((held.level, held.network.then_some("network")));
        }
        let whole = block.network.is_some_and(|network| network.whole);
        let network = whole.then(|| self.keyer.network(client))?;
        let held = state.board.held(network, now)?;
        Some((held.level, Some("network")))
    }

    /// As [`Scoring::gate`] for a request with the subject of a token that
    /// its route verified, in a policy that scores subjects. A stage of the
    /// subject holds the request from any address.
    ///
    /// With `spares`, the caller has not asked [`Scoring::gate`] for this
    /// request: a subject that no stage holds goes on, also from an address
    /// that a stage holds, and the record says that it was spared. Without
    /// it the address was asked first and this only adds the subject.
    pub fn gate_subject(
        &self,
        client: IpAddr,
        subject: &[u8],
        block: &Block,
        now: Tick,
        route: Option<String>,
        audit: &mut AuditRecord,
    ) -> Option<Decision> {
        let scored = block.subject?;
        if block.mode != Mode::Enforce {
            return None;
        }
        let guard = self.state.load();
        let state = guard.as_ref()?;
        if let Some(held) = state.board.held(self.keyer.subject(subject), now) {
            return self.refuse(block, held.level, Some("subject"), route, audit);
        }
        // A stage that only records holds nobody, so there is nothing to
        // be spared from.
        let stopped = |(level, _): (u8, _)| {
            let stage = block.stages.get(usize::from(level).checked_sub(1)?)?;
            stage.action.enforces().then_some(())
        };
        let held = self.held(state, block, client, now);
        if scored.spares && held.and_then(stopped).is_some() {
            audit.scoring = Some(ScoringRecord::spared("enforce"));
        }
        None
    }

    /// Holds a request that a stage slows, and lets it go on:
    /// `None`. Call it after [`Scoring::gate`] and after
    /// [`Scoring::gate_subject`], before the body of the request is read. A
    /// request that no stage slows returns at once, and one that has waited
    /// does not wait again.
    ///
    /// The places to wait in are bounded, see [`crate::slow`]. A request
    /// that finds none is refused with 429 and the reason of the stage: a
    /// client that a stage slows is not let through fast because it sent
    /// many requests at once. The place is the one of the address, and the
    /// one of `subject` when the stage is the stage of that subject.
    pub async fn slow(
        &self,
        client: IpAddr,
        subject: Option<&[u8]>,
        waited: &mut Option<u32>,
        route: Option<String>,
        audit: &mut AuditRecord,
    ) -> Option<Decision> {
        let record = audit.scoring.as_mut()?;
        let asked = record.slow.take()?;
        if let Some(ms) = *waited {
            record.slowed_ms = Some(ms);
            return None;
        }
        let who = match subject.filter(|_| record.by == Some("subject")) {
            Some(bytes) => crate::slow::Who::Subject(self.keyer.subject(bytes)),
            None => crate::slow::Who::Address(client),
        };
        match crate::slow::Place::take(who) {
            Ok(_place) => {
                let wait = crate::slow::wait(asked.delay_ms, asked.jitter_ms);
                tokio::time::sleep(wait).await;
                let ms = wait.as_millis() as u32;
                (*waited, record.slowed_ms) = (Some(ms), Some(ms));
                self.counters.slowed.with_label_values(&["waited"]).inc();
                None
            }
            Err(full) => {
                self.counters.slowed.with_label_values(&[full.name()]).inc();
                // A refusal: the request is not scored, so it cannot keep
                // its client in the stage.
                record.enforced = true;
                let mut decision = Decision::allow(route);
                decision.action = Action::Block {
                    status: Block::DEFAULT_STATUS,
                };
                if let Some(reason) = record.reason.as_deref()
                    && let Ok(reason) = arkgate_engine::decision::ReasonCode::new(reason)
                {
                    decision.reasons.push(reason);
                }
                Some(decision)
            }
        }
    }

    /// Reads the proof of a request that a stage asks work of.
    /// Call it after [`Scoring::gate`] and after [`Scoring::gate_subject`].
    /// A request that no stage asks returns at once. One with the proof
    /// goes on, `None`. Every other one is answered with the status of the
    /// stage, the token and how many bits it takes: the decision, and the
    /// headers of the answer.
    ///
    /// The token is the one of the address, and the one of `subject` when
    /// the stage is the stage of that subject.
    ///
    /// One request carries one proof. `done` is how long the stage of the
    /// address lets a proof be good, once the request had it there. The
    /// stage of its subject then reads the same proof and not one of the
    /// subject: it has to have the bits that this stage asks for, and a
    /// client that is short of them is told to go on with the token of
    /// its address.
    pub fn work(
        &self,
        client: IpAddr,
        subject: Option<&[u8]>,
        request: &pingora::http::RequestHeader,
        done: &mut Option<u32>,
        route: Option<String>,
        audit: &mut AuditRecord,
    ) -> Option<(Decision, AnswerHeaders)> {
        use crate::work::{Asked, Holder, Verdict};
        let record = audit.scoring.as_mut()?;
        let asked = record.work.take()?;
        let of_subject = subject.filter(|_| record.by == Some("subject"));
        let (holder, valid) = match (*done, of_subject) {
            (Some(valid), _) => (Holder::Address(client), valid),
            (None, Some(bytes)) => (Holder::Subject(bytes), asked.valid_secs),
            (None, None) => (Holder::Address(client), asked.valid_secs),
        };
        let now = crate::snapshot::now();
        let verdict = crate::work::proof_of(request)
            .map(|proof| crate::work::check(proof, holder, now, valid, asked.bits));
        let event = verdict.map_or("asked", Verdict::name);
        self.counters.worked.with_label_values(&[event]).inc();
        record.worked = Some(event);
        if verdict == Some(Verdict::Passed) {
            done.get_or_insert(valid);
            return None;
        }
        // An answer of the proxy: the request is not scored, so it cannot
        // keep its client in the stage.
        record.enforced = true;
        let mut decision = Decision::allow(route);
        if let Some(reason) = record.reason.as_deref()
            && let Ok(reason) = arkgate_engine::decision::ReasonCode::new(reason)
        {
            decision.reasons.push(reason);
        }
        let page = crate::work::wants_page(request);
        let answer = crate::work::token(holder, now, valid).and_then(|(token, age)| {
            let asked = Asked {
                token,
                bits: asked.bits,
                age,
            };
            crate::work::answer(&asked, page)
        });
        // Without random bytes there is no token, and the client is
        // refused as by a stage that refuses.
        let Some((body, headers)) = answer else {
            decision.action = Action::Block {
                status: asked.status,
            };
            return Some((decision, Vec::new()));
        };
        decision.action = Action::Respond {
            status: asked.status,
            body,
            content_type: None,
        };
        Some((decision, headers))
    }

    /// The decision of stage `level`, and the record of a request that a
    /// stage stopped. A stage that only records stops nothing. One that
    /// slows leaves what it asks in the record, for [`Scoring::slow`], and
    /// one that asks for work for [`Scoring::work`].
    fn refuse(
        &self,
        block: &Block,
        level: u8,
        by: Option<&'static str>,
        route: Option<String>,
        audit: &mut AuditRecord,
    ) -> Option<Decision> {
        let stage = block.stages.get(usize::from(level).checked_sub(1)?)?;
        let mut work = None;
        let (action, slow) = match &stage.action {
            ScoringAction::Challenge {
                bits,
                valid_secs,
                status,
                ..
            } => {
                work = Some(Working {
                    bits: *bits,
                    valid_secs: *valid_secs,
                    status: *status,
                });
                (None, None)
            }
            ScoringAction::Block { status, .. } => (Some(Action::Block { status: *status }), None),
            ScoringAction::Divert { upstream, .. } => {
                let action = Action::Divert {
                    upstream: upstream.clone(),
                    strip_credentials: true,
                };
                (Some(action), None)
            }
            ScoringAction::Respond {
                status,
                body,
                content_type,
                ..
            } => {
                let action = Action::Respond {
                    status: *status,
                    body: body.clone(),
                    content_type: content_type.clone(),
                };
                (Some(action), None)
            }
            ScoringAction::Slow {
                delay_ms,
                jitter_ms,
                ..
            } => {
                let slow = Slowing {
                    delay_ms: *delay_ms,
                    jitter_ms: *jitter_ms,
                };
                (None, Some(slow))
            }
            ScoringAction::Detect => return None,
        };
        let labels = [action_name(&stage.action), by.unwrap_or("ip")];
        self.counters.enforced.with_label_values(&labels).inc();
        audit.scoring = Some(ScoringRecord {
            mode: "enforce",
            score: None,
            stage: level,
            action: Some(action_name(&stage.action)),
            reason: Some(stage.reason.as_str().to_owned()),
            inputs: Vec::new(),
            fed: Vec::new(),
            // A request that a stage slows goes on and is scored, and so
            // does one that has the work that a stage asks for.
            enforced: action.is_some(),
            by,
            spared: false,
            subject: None,
            network: None,
            campaign: None,
            rhythm: None,
            slowed_ms: None,
            slow,
            worked: None,
            work,
        });
        let action = action?;
        let mut decision = Decision::allow(route);
        decision.action = action;
        decision.reasons.push(stage.reason.clone());
        Some(decision)
    }

    /// Counts one finished request of its client and writes the field of
    /// the audit record. The answer is with the client by now. A request
    /// that a stage stopped is not counted: its refusal would feed the score
    /// that refused it. It is counted only when the policy says so with the
    /// input `persistence`, see [`Scoring::persisted`].
    ///
    /// An address of a trusted ingress is never scored: it is the address
    /// of a load balancer that the clients of many others share, and a
    /// stage that holds it would refuse its health probes and everyone
    /// behind it.
    pub fn observe(
        &self,
        block: &Block,
        trust: &[Ingress],
        event: &mut AuditRecord,
        rate_limited: bool,
        now: Tick,
    ) {
        let _ = self.observe_as(block, trust, event, rate_limited, Also::default(), now);
    }

    /// As [`Scoring::observe`] for a request that may have the subject of a
    /// verified token. The request is counted for its address,
    /// and for its network and its subject when the policy scores them.
    /// The network is counted first: an address that does again what its
    /// network is held for, while the stage of the network enforces, is
    /// held by that stage.
    pub fn observe_as(
        &self,
        block: &Block,
        trust: &[Ingress],
        event: &mut AuditRecord,
        rate_limited: bool,
        Also {
            signature,
            subject,
            samples,
            span,
        }: Also<'_>,
        now: Tick,
    ) -> Option<Scored> {
        if is_ingress(trust, event.client) {
            return None;
        }
        if event.scoring.as_ref().is_some_and(|record| record.enforced) {
            return self.persisted(block, event, subject, now);
        }
        let guard = self.state.load();
        let state = guard.as_ref()?;
        let spared = event.scoring.as_ref().is_some_and(|record| record.spared);
        // What a stage that slows did to this request before it went on,
        // and what became of the work that a stage asked of it.
        let slowed_ms = event.scoring.as_ref().and_then(|record| record.slowed_ms);
        let worked = event.scoring.as_ref().and_then(|record| record.worked);
        let mut inputs = inputs_of(event, rate_limited);
        // A campaign. Every request is counted for its
        // signature, and one with an input of the policy is told when the
        // clients with that signature are a campaign. It then has the
        // input `campaign` too, for the score of its address.
        let campaigns = state.campaigns.as_ref().filter(|_| signature != 0);
        let seen = campaigns.and_then(|kept| {
            let scored = state.plan.counted(inputs & !NOT_OF_A_CAMPAIGN) != 0;
            let client = self.keyer.key(event.client);
            kept.table
                .observe(signature, client, scored, now, &kept.test)
        });
        if seen.is_some() {
            inputs |= 1 << ScoringInputId::Campaign as usize;
        }
        // A rhythm. Every request is counted for the pace of
        // its client, and one with an input of the policy is told when
        // the client sends one request at a time and thinks between them.
        // It then has the input `rhythm` too.
        let paced = state.rhythms.as_ref().zip(span).and_then(|(kept, span)| {
            let client = self.keyer.key(event.client);
            kept.table.observe(client, span.0, span.1, &kept.test)
        });
        let paced = paced.filter(|_| state.plan.counted(inputs & !NOT_OF_A_CAMPAIGN) != 0);
        if paced.is_some() {
            inputs |= 1 << ScoringInputId::Rhythm as usize;
        }
        // No browser under the name of one. A person behind a
        // proxy that opens TLS for them looks the same, so it counts for
        // a request that did something, and for no other.
        let unlike = event.shape.as_ref();
        let unlike = unlike.is_some_and(|shape| shape.false_browser());
        if unlike && state.plan.counted(inputs & !NOT_OF_A_CAMPAIGN) != 0 {
            inputs |= 1 << ScoringInputId::FalseBrowser as usize;
        }
        for (index, id) in ScoringInputId::ALL.into_iter().enumerate() {
            if inputs & (1 << index) != 0 {
                self.counters.inputs.with_label_values(&[id.name()]).inc();
            }
        }
        let inputs_network = inputs_for(event, rate_limited, "network");
        let inputs_subject = inputs_for(event, rate_limited, "subject");
        let subject = subject.filter(|_| block.subject.is_some());
        let scored = Scored {
            keys: [
                self.keyer.key(event.client),
                block
                    .network
                    .map_or(0, |_| self.keyer.network(event.client)),
                subject.map_or(0, |bytes| self.keyer.subject(bytes)),
            ],
            inputs: [inputs, inputs_network, inputs_subject],
            again: bits_of(samples),
        };
        let Applied {
            network,
            outcome,
            subject,
        } = self.apply(state, block, &scored, now)?;

        let stage_of = |level: u8| {
            let stage = level.checked_sub(1)?;
            block.stages.get(usize::from(stage))
        };
        let other = |outcome: Option<Outcome>, inputs: Inputs| {
            let outcome = outcome.filter(|outcome| outcome.score > 0 || outcome.level > 0)?;
            let stage = stage_of(outcome.level);
            Some(ScoringOther {
                score: outcome.score,
                stage: outcome.level,
                action: stage.map(|stage| action_name(&stage.action)),
                reason: stage.map(|stage| stage.reason.as_str().to_owned()),
                inputs: names(inputs & signal_bits()),
            })
        };
        let (subject, network) = (
            other(subject, inputs_subject),
            other(network, inputs_network),
        );
        for reason in [&subject, &network]
            .into_iter()
            .flatten()
            .filter_map(|other| other.reason.as_ref())
        {
            if !event.shadow_reasons.contains(reason) {
                event.shadow_reasons.push(reason.clone());
            }
        }

        if !outcome.refused {
            self.counters.score.observe(f64::from(outcome.score));
            let label = LEVELS[usize::from(outcome.level.min(4))];
            self.counters.requests.with_label_values(&[label]).inc();
        }
        let stage = stage_of(outcome.level).filter(|_| !outcome.refused);
        if let Some(stage) = stage {
            let reason = stage.reason.as_str().to_owned();
            if !event.shadow_reasons.contains(&reason) {
                event.shadow_reasons.push(reason);
            }
        }
        let campaign = seen.map(|seen| CampaignRecord {
            clients: seen.clients,
            samples: seen.samples,
            share: seen.share,
        });
        let quiet = outcome.refused || (outcome.score == 0 && inputs == 0);
        if quiet && !spared && subject.is_none() && network.is_none() {
            return Some(scored);
        }
        event.scoring = Some(ScoringRecord {
            mode: mode_name(block.mode),
            score: (!outcome.refused).then_some(outcome.score),
            stage: outcome.level,
            action: stage.map(|stage| action_name(&stage.action)),
            reason: stage.map(|stage| stage.reason.as_str().to_owned()),
            inputs: names(inputs),
            fed: names(outcome.fed),
            enforced: false,
            by: None,
            spared,
            subject,
            network,
            campaign,
            rhythm: paced.map(|seen| RhythmRecord {
                run: seen.run,
                varied: seen.varied,
                pause_ms: seen.pause_ms,
            }),
            slowed_ms,
            slow: None,
            worked,
            work: None,
        });
        Some(scored)
    }

    /// Counts a request that a stage answered, diverted or refused, when the policy gives the input `persistence` a weight, and
    /// only then. It is counted for the client whose stage it was: the
    /// subject for the stage of a subject, and the address otherwise, also
    /// when the stage is the one of its network, so that the neighbours of
    /// a client do not pay for what it goes on doing.
    ///
    /// The input lifts a client that goes on while it is held to the stage
    /// above. It does not make a stage longer: a stage ends at its `hold`
    /// whatever the score, and the client is then one stage down.
    fn persisted(
        &self,
        block: &Block,
        event: &mut AuditRecord,
        subject: Option<&[u8]>,
        now: Tick,
    ) -> Option<Scored> {
        let bit: Inputs = 1 << ScoringInputId::Persistence as usize;
        let guard = self.state.load();
        let state = guard.as_ref()?;
        if state.plan.counted(bit) == 0 {
            return None;
        }
        let record = event.scoring.as_mut()?;
        let of_subject = record.by == Some("subject");
        let subject = subject.filter(|_| of_subject && block.subject.is_some());
        if of_subject && subject.is_none() {
            return None;
        }
        record.inputs = names(bit);
        let name = ScoringInputId::Persistence.name();
        self.counters.inputs.with_label_values(&[name]).inc();
        let scored = Scored {
            keys: [
                self.keyer.key(event.client),
                0,
                subject.map_or(0, |bytes| self.keyer.subject(bytes)),
            ],
            inputs: match of_subject {
                true => [0, 0, bit],
                false => [bit, 0, 0],
            },
            again: 0,
        };
        self.apply(state, block, &scored, now)?;
        Some(scored)
    }

    /// Counts what another replica tells of a request: the same
    /// inputs for the same clients, at the time of this replica. Runs on
    /// the thread of the store. A record that feeds no score of this
    /// policy changes nothing, so a table is not filled with the clients
    /// of requests that did nothing.
    pub fn learn(&self, block: &Block, scored: &Scored, now: Tick) {
        let guard = self.state.load();
        let Some(state) = guard.as_ref() else {
            return;
        };
        let [inputs, network, subject] = scored.inputs;
        if state
            .plan
            .counted(inputs | network | subject | scored.again)
            == 0
        {
            return;
        }
        self.apply(state, block, scored, now);
    }

    /// Counts a request for its address, and for its network and its
    /// subject when the policy scores them and the request has them, and
    /// writes the board. `None` when the table could not be read, or when
    /// there is no address to count for.
    ///
    /// The network is counted first: an address that does again what its
    /// network is held for, while the stage of the network enforces, is
    /// held by that stage.
    fn apply(&self, state: &State, block: &Block, scored: &Scored, now: Tick) -> Option<Applied> {
        let [key, network_key, subject_key] = scored.keys;
        let [inputs, inputs_network, inputs_subject] = scored.inputs;
        if key == 0 {
            return None;
        }
        let enforcing = |level: u8| {
            let stage = level.checked_sub(1)?;
            let stage = block.stages.get(usize::from(stage))?;
            stage.action.enforces().then_some(stage)
        };

        // The network. It gets a slot only once something feeds its score.
        // It is on the board only when the policy holds a network as a
        // whole.
        let network = block
            .network
            .filter(|_| network_key != 0)
            .and_then(|scored| {
                let key = network_key;
                let place = state.plan.counted(inputs_network) != 0;
                let board = |outcome: &Outcome| match enforcing(outcome.level) {
                    Some(_) if scored.whole => state.board.hold(key, outcome.level, outcome.until),
                    None if scored.whole && outcome.previous > 0 => state.board.release(key),
                    _ => {}
                };
                self.other(
                    state,
                    block,
                    key,
                    inputs_network,
                    place,
                    "network",
                    now,
                    board,
                )
            });
        // The address is held by the stage of its network when that stage
        // enforces and the address did, at this request, what a network is
        // held for: it had an input of its own, a signal fired for the
        // network at it, or it was one more of the failures that a signal
        // counts which has fed the score of the network. A request that
        // only asks for a page is none of these, so the neighbours of an
        // attacker go on.
        let again = scored.again & network.map_or(0, |outcome| outcome.fed);
        let struck = network
            .filter(|outcome| enforcing(outcome.level).is_some())
            .filter(|_| state.plan.counted(inputs | inputs_network | again) != 0);

        // The board follows the stage and is written under the lock of the
        // shard of the client, so that two observations of one client reach
        // it in the order that they reached the table. A client that holds
        // an enforcing stage is written again at each request, so an entry
        // that another client took over comes back.
        let board = |outcome: &Outcome| {
            #[cfg(test)]
            {
                let hook = self.before_board.lock().ok().and_then(|hook| hook.clone());
                if let Some(hook) = hook {
                    hook(now);
                }
            }
            match (enforcing(outcome.level), struck) {
                (Some(_), _) => state.board.hold(key, outcome.level, outcome.until),
                (None, Some(net)) => state.board.hold_as(key, net.level, net.until, true),
                // What the network holds the address for stays to its end.
                (None, None) if outcome.previous > 0 => state.board.release_own(key),
                (None, None) => {}
            }
        };
        let run = || {
            state
                .table
                .observe_with(key, now, inputs, &state.plan, board)
        };
        let outcome = match catch_unwind(AssertUnwindSafe(run)) {
            Ok(Some(outcome)) => outcome,
            Ok(None) => {
                self.counters.table.with_label_values(&["lock"]).inc();
                return None;
            }
            Err(_) => {
                self.counters.table.with_label_values(&["panic"]).inc();
                return None;
            }
        };
        if outcome.refused {
            self.counters.table.with_label_values(&["refused"]).inc();
        } else {
            if outcome.evicted {
                self.counters.table.with_label_values(&["evicted"]).inc();
            }
            self.entered(block, &outcome, "ip");
        }

        // The subject, with an entry of its own on the board.
        let subject = block.subject.filter(|_| subject_key != 0).and_then(|_| {
            let key = subject_key;
            let place = state.plan.counted(inputs_subject) != 0;
            let board = |outcome: &Outcome| match enforcing(outcome.level) {
                Some(_) => state.board.hold(key, outcome.level, outcome.until),
                None if outcome.previous > 0 => state.board.release(key),
                None => {}
            };
            self.other(
                state,
                block,
                key,
                inputs_subject,
                place,
                "subject",
                now,
                board,
            )
        });
        Some(Applied {
            network,
            outcome,
            subject,
        })
    }

    /// Counts a client that entered a higher stage.
    fn entered(&self, block: &Block, outcome: &Outcome, kind: &'static str) {
        let stage = outcome.level.checked_sub(1);
        let stage = stage.and_then(|at| block.stages.get(usize::from(at)));
        if outcome.level > outcome.previous
            && let Some(stage) = stage
        {
            let label = LEVELS[usize::from(outcome.level.min(4))];
            let labels = [
                label,
                action_name(&stage.action),
                mode_name(block.mode),
                kind,
            ];
            self.counters.stages.with_label_values(&labels).inc();
        }
    }

    /// Counts one finished request for its network or its subject. `None`
    /// when there is nothing to say: the table could not be read, or it had
    /// no place.
    #[allow(clippy::too_many_arguments)]
    fn other(
        &self,
        state: &State,
        block: &Block,
        key: u64,
        inputs: Inputs,
        place: bool,
        kind: &'static str,
        now: Tick,
        board: impl FnOnce(&Outcome),
    ) -> Option<Outcome> {
        let run = || {
            state
                .table
                .observe_as(key, now, inputs, &state.plan, place, board)
        };
        let outcome = match catch_unwind(AssertUnwindSafe(run)) {
            Ok(Some(outcome)) => outcome,
            Ok(None) => {
                self.counters.table.with_label_values(&["lock"]).inc();
                return None;
            }
            Err(_) => {
                self.counters.table.with_label_values(&["panic"]).inc();
                return None;
            }
        };
        if outcome.refused {
            self.counters.table.with_label_values(&["refused"]).inc();
            return None;
        }
        if outcome.evicted {
            self.counters.table.with_label_values(&["evicted"]).inc();
        }
        self.entered(block, &outcome, kind);
        Some(outcome)
    }
}

/// The label of a stage.
const LEVELS: [&str; 5] = ["0", "1", "2", "3", "4"];

#[cfg(test)]
mod tests {
    use super::*;
    use arkgate_engine::{
        decision::ReasonCode,
        ir::ClientIpSource,
        scoring::{ScoringInput, ScoringStage},
    };

    fn block(hold_ticks: u32) -> Block {
        Block {
            mode: Mode::Enforce,
            half_life_ticks: 6_000,
            inputs: vec![ScoringInput {
                id: ScoringInputId::StrictHttp,
                weight: 100,
            }],
            stages: vec![ScoringStage {
                enter: 100,
                leave: 10,
                action: ScoringAction::Block {
                    status: 429,
                    hold_ticks,
                },
                reason: ReasonCode::new("SCORE_BLOCK").unwrap(),
            }],
            subject: None,
            network: None,
            global: false,
            campaign: None,
            rhythm: None,
        }
    }

    fn policy(scoring: Block, trust: Vec<Ingress>) -> CompiledPolicy {
        CompiledPolicy {
            schema_version: 1,
            trust,
            routes: Vec::new(),
            rules: Vec::new(),
            exceptions: Vec::new(),
            crs: None,
            behavior: None,
            scoring: Some(scoring),
            flows: Vec::new(),
            ..CompiledPolicy::default()
        }
    }

    fn ingress() -> Ingress {
        Ingress {
            id: "lb".into(),
            peer_cidrs: vec!["192.0.2.0/24".parse().unwrap()],
            mtls_required: false,
            client_ip: ClientIpSource::Header {
                name: "x-edge-ip".into(),
            },
        }
    }

    fn invalid(client: &str) -> AuditRecord {
        let mut event = AuditRecord::start(
            crate::ListenerMode::Waf,
            "192.0.2.1".parse().unwrap(),
            "p".into(),
        );
        event.client = client.parse().unwrap();
        event.reasons = vec!["INVALID_HTTP".into()];
        event
    }

    fn scoring() -> Scoring {
        Scoring::new(1_024, &Metrics::new().unwrap()).unwrap()
    }

    #[test]
    fn an_ingress_address_is_never_scored() {
        let block = block(600);
        let policy = policy(block.clone(), vec![ingress()]);
        let scoring = scoring();
        scoring.retain(&policy);
        let trust = &policy.trust;
        // The balancer itself: malformed requests of its clients must not
        // hold it.
        for _ in 0..5 {
            let mut event = invalid("192.0.2.1");
            scoring.observe(&block, trust, &mut event, false, 10);
            assert!(event.scoring.is_none());
        }
        let balancer: IpAddr = "192.0.2.1".parse().unwrap();
        let mut audit = invalid("192.0.2.1");
        assert!(
            scoring
                .gate(balancer, &block, 11, None, &mut audit)
                .is_none()
        );
        // A client behind it is scored and held.
        let mut event = invalid("198.51.100.5");
        scoring.observe(&block, trust, &mut event, false, 10);
        assert_eq!(event.scoring.as_ref().map(|s| s.stage), Some(1));
        let client: IpAddr = "198.51.100.5".parse().unwrap();
        assert!(scoring.gate(client, &block, 11, None, &mut audit).is_some());
    }

    #[test]
    fn a_change_of_only_a_hold_keeps_the_scores() {
        let first = block(600);
        let scoring = scoring();
        scoring.retain(&policy(first.clone(), vec![]));
        let mut event = invalid("198.51.100.5");
        scoring.observe(&first, &[], &mut event, false, 10);
        let client: IpAddr = "198.51.100.5".parse().unwrap();
        let mut audit = invalid("198.51.100.5");
        assert!(scoring.gate(client, &first, 11, None, &mut audit).is_some());

        let second = block(1_200);
        scoring.retain(&policy(second.clone(), vec![]));
        assert!(
            scoring
                .gate(client, &second, 12, None, &mut audit)
                .is_some()
        );
        // A threshold that changed starts again.
        let mut third = block(1_200);
        third.stages[0].enter = 200;
        third.stages[0].leave = 20;
        scoring.retain(&policy(third.clone(), vec![]));
        assert!(scoring.gate(client, &third, 13, None, &mut audit).is_none());
    }

    #[test]
    fn concurrent_observations_of_one_client_leave_the_board_as_the_table() {
        use std::sync::Arc;
        let block = Arc::new(block(600));
        let scoring = Arc::new(scoring());
        scoring.retain(&policy((*block).clone(), vec![]));
        let client: IpAddr = "198.51.100.5".parse().unwrap();
        let threads: Vec<_> = (0..4)
            .map(|_| {
                let (scoring, block) = (scoring.clone(), block.clone());
                std::thread::spawn(move || {
                    for tick in 0..2_000u32 {
                        // Alternating bad and quiet requests move the stage up and down.
                        let mut event = invalid("198.51.100.5");
                        if tick % 2 == 1 {
                            event.reasons.clear();
                        }
                        scoring.observe(&block, &[], &mut event, false, 100 + tick);
                    }
                })
            })
            .collect();
        for thread in threads {
            thread.join().unwrap();
        }
        // The board agrees with the table: a client that the table holds is
        // held on the board, and one that it does not hold is free.
        let state = scoring.state.load();
        let state = state.as_ref().unwrap();
        let key = scoring.keyer.key(client);
        let now = 2_100;
        let held = state.board.check(key, now).is_some();
        let outcome = state.table.observe(key, now, 0, &state.plan).unwrap();
        assert_eq!(held, outcome.level > 0 && ahead_of(outcome.until, now));
    }

    fn ahead_of(until: u32, now: u32) -> bool {
        until.wrapping_sub(now) != 0 && until.wrapping_sub(now) < 1 << 31
    }

    #[test]
    fn the_board_is_written_before_another_observation_of_the_client_can_run() {
        use std::sync::{Arc, Condvar, Mutex};
        use std::time::Duration;
        let block = Arc::new(block(600));
        let scoring = Arc::new(scoring());
        scoring.retain(&policy((*block).clone(), vec![]));
        // The thread of the first observation (tick 10) stops just before it
        // writes the board and waits to be let go.
        let gate = Arc::new((Mutex::new((false, false)), Condvar::new()));
        let hook_gate = gate.clone();
        *scoring.before_board.lock().unwrap() = Some(Arc::new(move |now| {
            if now != 10 {
                return;
            }
            let (state, signal) = &*hook_gate;
            let mut state = state.lock().unwrap();
            state.0 = true;
            signal.notify_all();
            while !state.1 {
                state = signal.wait(state).unwrap();
            }
        }));
        let first = {
            let (scoring, block) = (scoring.clone(), block.clone());
            std::thread::spawn(move || {
                let mut event = invalid("198.51.100.5");
                scoring.observe(&block, &[], &mut event, false, 10);
            })
        };
        {
            let (state, signal) = &*gate;
            let mut state = state.lock().unwrap();
            while !state.0 {
                state = signal.wait(state).unwrap();
            }
        }
        // A later observation of the same client, long after, which leaves
        // the stage. It must wait for the first one to finish.
        let second = {
            let (scoring, block) = (scoring.clone(), block.clone());
            std::thread::spawn(move || {
                let mut event = invalid("198.51.100.5");
                event.reasons.clear();
                scoring.observe(&block, &[], &mut event, false, 100_000);
            })
        };
        std::thread::sleep(Duration::from_millis(300));
        {
            let (state, signal) = &*gate;
            state.lock().unwrap().1 = true;
            signal.notify_all();
        }
        first.join().unwrap();
        second.join().unwrap();
        // The client left the stage at the end, so the board must not hold
        // it, though the first thread wrote its hold last in time.
        let client: IpAddr = "198.51.100.5".parse().unwrap();
        let state = scoring.state.load();
        let state = state.as_ref().unwrap();
        assert!(state.board.check(scoring.keyer.key(client), 11).is_none());
    }
}

/// The scores of the network of an address and of the subject of a token,
#[cfg(test)]
mod kinds_tests {
    use super::*;
    use crate::{BehaviorEvidence, BehaviorRecord, BehaviorSignalRecord};
    use arkgate_engine::{
        decision::ReasonCode,
        scoring::{ScoringInput, ScoringNetwork, ScoringStage, ScoringSubject},
    };

    const HOLD: u32 = 600;

    /// `strict-http` at 100 and `enumeration` at 60, and one stage that
    /// blocks from 100 for a minute.
    fn block(network: Option<ScoringNetwork>, subject: Option<ScoringSubject>) -> Block {
        let input = |id, weight| ScoringInput { id, weight };
        Block {
            mode: Mode::Enforce,
            half_life_ticks: 6_000,
            inputs: vec![
                input(ScoringInputId::StrictHttp, 100),
                input(ScoringInputId::Enumeration, 60),
            ],
            stages: vec![ScoringStage {
                enter: 100,
                leave: 10,
                action: ScoringAction::Block {
                    status: 429,
                    hold_ticks: HOLD,
                },
                reason: ReasonCode::new("SCORE_BLOCK").unwrap(),
            }],
            subject,
            network,
            global: false,
            campaign: None,
            rhythm: None,
        }
    }

    fn strikes() -> Option<ScoringNetwork> {
        Some(ScoringNetwork { whole: false })
    }

    fn started(block: &Block) -> Scoring {
        let scoring = Scoring::new(1_024, &Metrics::new().unwrap()).unwrap();
        scoring.retain(&CompiledPolicy {
            schema_version: 1,
            trust: Vec::new(),
            routes: Vec::new(),
            rules: Vec::new(),
            exceptions: Vec::new(),
            crs: None,
            behavior: None,
            scoring: Some(block.clone()),
            flows: Vec::new(),
            ..CompiledPolicy::default()
        });
        scoring
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    /// A request that did nothing.
    fn plain(client: &str) -> AuditRecord {
        let mut event = AuditRecord::start(crate::ListenerMode::Waf, ip(client), "p".into());
        event.client = ip(client);
        event
    }

    /// A request that the HTTP check refused: an input of its own.
    fn invalid(client: &str) -> AuditRecord {
        let mut event = plain(client);
        event.reasons = vec!["INVALID_HTTP".into()];
        event
    }

    /// A request at which `enumeration` fired for the client of a kind.
    fn fired(client: &str, entity: &'static str) -> AuditRecord {
        let mut event = plain(client);
        event.behavior = Some(BehaviorRecord {
            mode: "shadow",
            entity,
            scores: Default::default(),
            stage: None,
            signals: vec![BehaviorSignalRecord {
                id: "enumeration",
                contribution: 25,
                confidence: 50,
                window_s: 300,
                evidence: BehaviorEvidence { samples: 80 },
            }],
            also: Vec::new(),
        });
        event
    }

    fn held(scoring: &Scoring, block: &Block, client: &str, now: Tick) -> Option<ScoringRecord> {
        let mut audit = plain(client);
        let decision = scoring.gate(ip(client), block, now, None, &mut audit)?;
        assert_eq!(decision.action, Action::Block { status: 429 });
        let reasons: Vec<&str> = decision.reasons.iter().map(|r| r.as_str()).collect();
        assert_eq!(reasons, ["SCORE_BLOCK"]);
        audit.scoring
    }

    fn held_subject(
        scoring: &Scoring,
        block: &Block,
        client: &str,
        subject: &[u8],
        now: Tick,
    ) -> (bool, Option<ScoringRecord>) {
        let mut audit = plain(client);
        let decision = scoring.gate_subject(ip(client), subject, block, now, None, &mut audit);
        (decision.is_some(), audit.scoring)
    }

    fn observe(scoring: &Scoring, block: &Block, event: &mut AuditRecord, also: Also, now: Tick) {
        scoring.observe_as(block, &[], event, false, also, now);
    }

    /// Puts the network 198.51.100.0/24 into its stage through two firings
    /// of a signal of the network, at requests of `.1` and `.2`.
    fn hostile(scoring: &Scoring, block: &Block) {
        for (client, now) in [("198.51.100.1", 10), ("198.51.100.2", 11)] {
            let mut event = fired(client, "network");
            observe(scoring, block, &mut event, Also::default(), now);
        }
    }

    #[test]
    fn a_network_in_a_stage_holds_the_address_that_does_it_again() {
        let block = block(strikes(), None);
        let scoring = started(&block);
        hostile(&scoring, &block);
        // The signal is of the network: it fed no address. The address at
        // whose request the stage was entered is the first that is held.
        assert!(held(&scoring, &block, "198.51.100.1", 12).is_none());
        let record = held(&scoring, &block, "198.51.100.2", 12).unwrap();
        assert_eq!((record.by, record.enforced), (Some("network"), true));
        assert_eq!((record.stage, record.score), (1, None));
        let text = serde_json::to_string(&record).unwrap();
        assert_eq!(
            text,
            r#"{"mode":"enforce","stage":1,"action":"block","reason":"SCORE_BLOCK","enforced":true,"by":"network"}"#
        );

        // A neighbour that asks for a page that exists goes on, as often as
        // it likes. Its record has the score of its network.
        for now in 12..40 {
            let mut event = plain("198.51.100.3");
            observe(&scoring, &block, &mut event, Also::default(), now);
            assert!(held(&scoring, &block, "198.51.100.3", now).is_none());
            let record = event.scoring.unwrap();
            assert_eq!((record.score, record.stage, record.by), (Some(0), 0, None));
            let network = record.network.unwrap();
            assert_eq!((network.stage, network.action), (1, Some("block")));
            assert!(network.score >= 100 && network.inputs.is_empty());
            assert!(event.shadow_reasons.contains(&"SCORE_BLOCK".to_owned()));
        }
        // One more path that does not exist, the failure that the network
        // is held for, and that address is held: no signal fired, and the
        // address has no input of its own.
        let again = Also {
            signature: 0,
            subject: None,
            samples: &["enumeration"],
            span: None,
        };
        let mut event = plain("198.51.100.4");
        observe(&scoring, &block, &mut event, again, 40);
        assert!(!event.scoring.as_ref().unwrap().enforced);
        let record = held(&scoring, &block, "198.51.100.4", 41).unwrap();
        assert_eq!(record.by, Some("network"));
        // A failure that the network is not held for holds nobody.
        let other = Also {
            signature: 0,
            subject: None,
            samples: &["object-probing", "sequential-id"],
            span: None,
        };
        let mut event = plain("198.51.100.5");
        observe(&scoring, &block, &mut event, other, 41);
        assert!(held(&scoring, &block, "198.51.100.5", 42).is_none());
        // An input of its own does, and that is the stage of the address.
        let mut event = invalid("198.51.100.6");
        observe(&scoring, &block, &mut event, Also::default(), 42);
        let record = held(&scoring, &block, "198.51.100.6", 43).unwrap();
        assert_eq!(record.by, None);
        // The same failure in another network holds nobody.
        let mut event = plain("203.0.113.4");
        observe(&scoring, &block, &mut event, again, 43);
        assert!(held(&scoring, &block, "203.0.113.4", 44).is_none());
        assert!(event.scoring.is_none());

        let count = |by| scoring.counters.enforced.with_label_values(&["block", by]);
        assert_eq!((count("network").get(), count("ip").get()), (2, 1));
        let entered = |kind| {
            let labels = ["1", "block", "enforce", kind];
            scoring.counters.stages.with_label_values(&labels).get()
        };
        assert_eq!(
            (entered("network"), entered("ip"), entered("subject")),
            (1, 1, 0)
        );
    }

    #[test]
    fn the_hold_of_a_network_ends_with_the_stage_that_it_had() {
        let block = block(strikes(), None);
        let scoring = started(&block);
        hostile(&scoring, &block);
        // The stage of the network was entered at tick 11 and lasts a minute.
        let until = 11 + HOLD;
        // An address that is struck late is held to that end, not a minute
        // from its own request.
        let again = Also {
            signature: 0,
            subject: None,
            samples: &["enumeration"],
            span: None,
        };
        let mut event = plain("198.51.100.9");
        observe(&scoring, &block, &mut event, again, until - 50);
        assert!(held(&scoring, &block, "198.51.100.9", until - 1).is_some());
        assert!(held(&scoring, &block, "198.51.100.9", until).is_none());
        assert!(held(&scoring, &block, "198.51.100.2", until - 1).is_some());
        assert!(held(&scoring, &block, "198.51.100.2", until).is_none());
        // After the end the network is one stage down and holds nobody.
        let mut event = plain("198.51.100.10");
        observe(&scoring, &block, &mut event, again, until + 1);
        assert!(held(&scoring, &block, "198.51.100.10", until + 2).is_none());
    }

    #[test]
    fn the_stage_of_an_address_that_falls_does_not_end_the_hold_of_its_network() {
        let block = block(strikes(), None);
        let scoring = started(&block);
        let state = scoring.state.load_full().unwrap();
        let key = scoring.keyer.key(ip("198.51.100.7"));
        // The address was in a stage of its own and the network holds it.
        state.board.hold_as(key, 1, 500, true);
        state.board.release_own(key);
        assert_eq!(
            held(&scoring, &block, "198.51.100.7", 100).unwrap().by,
            Some("network")
        );
    }

    #[test]
    fn a_network_alone_holds_nobody_and_a_policy_without_the_node_scores_none() {
        // Without `whole` a network in its stage holds no address that did
        // nothing, however high its score is.
        let block = block(strikes(), None);
        let scoring = started(&block);
        for now in 0..20 {
            let mut event = fired("198.51.100.1", "network");
            observe(&scoring, &block, &mut event, Also::default(), now * 600);
        }
        for host in 3..=254u8 {
            let client = format!("198.51.100.{host}");
            assert!(
                held(&scoring, &block, &client, 11_500).is_none(),
                "{client}"
            );
        }
        // Without the node a signal of a network feeds nothing and holds
        // nobody, and the record has no field of a network.
        let block = super::kinds_tests::block(None, None);
        let scoring = started(&block);
        hostile(&scoring, &block);
        let mut event = invalid("198.51.100.3");
        observe(&scoring, &block, &mut event, Also::default(), 12);
        let record = event.scoring.unwrap();
        assert!(record.network.is_none() && record.subject.is_none());
        assert!(held(&scoring, &block, "198.51.100.2", 13).is_none());
        // In shadow nothing is held, and the record still has the network.
        let mut shadow = super::kinds_tests::block(strikes(), None);
        shadow.mode = Mode::Shadow;
        let scoring = started(&shadow);
        hostile(&scoring, &shadow);
        let mut audit = plain("198.51.100.2");
        let gate = scoring.gate(ip("198.51.100.2"), &shadow, 12, None, &mut audit);
        assert!(gate.is_none() && audit.scoring.is_none());
    }

    #[test]
    fn whole_holds_every_address_of_the_network_and_no_other() {
        let block = block(Some(ScoringNetwork { whole: true }), None);
        let scoring = started(&block);
        hostile(&scoring, &block);
        // An address that never sent a request is held, by the network.
        for client in ["198.51.100.77", "198.51.100.254", "::ffff:198.51.100.9"] {
            let record = held(&scoring, &block, client, 12).unwrap();
            assert_eq!(record.by, Some("network"), "{client}");
        }
        for client in ["198.51.101.77", "198.50.100.77", "2001:db8::1"] {
            assert!(held(&scoring, &block, client, 12).is_none(), "{client}");
        }
        // To the end of the stage, and then no longer.
        assert!(held(&scoring, &block, "198.51.100.77", 11 + HOLD - 1).is_some());
        assert!(held(&scoring, &block, "198.51.100.77", 11 + HOLD).is_none());
        // An IPv6 network is the /48, whatever the /64 is.
        for (client, now) in [("2001:db8:5:1::1", 700), ("2001:db8:5:2::1", 701)] {
            let mut event = fired(client, "network");
            observe(&scoring, &block, &mut event, Also::default(), now);
        }
        assert!(held(&scoring, &block, "2001:db8:5:ffff::9", 702).is_some());
        assert!(held(&scoring, &block, "2001:db8:6:1::1", 702).is_none());
    }

    #[test]
    fn the_stage_of_a_subject_holds_it_from_any_address() {
        let block = block(None, Some(ScoringSubject { spares: false }));
        let scoring = started(&block);
        let alice = Also {
            signature: 0,
            subject: Some(b"alice"),
            samples: &[],
            span: None,
        };
        let mut event = invalid("198.51.100.1");
        observe(&scoring, &block, &mut event, alice, 10);
        let record = event.scoring.unwrap();
        let subject = record.subject.unwrap();
        assert_eq!((subject.score, subject.stage), (100, 1));
        assert_eq!(subject.reason.as_deref(), Some("SCORE_BLOCK"));
        // From an address that nothing holds.
        let (stopped, record) = held_subject(&scoring, &block, "203.0.113.9", b"alice", 11);
        let record = record.unwrap();
        assert!(stopped && record.enforced);
        assert_eq!(record.by, Some("subject"));
        // No byte of the subject is in a record.
        assert!(!serde_json::to_string(&record).unwrap().contains("alice"));
        // Another subject from that address goes on, and so does a request
        // without one.
        let (stopped, record) = held_subject(&scoring, &block, "203.0.113.9", b"bob", 11);
        assert!(!stopped && record.is_none());
        assert!(held(&scoring, &block, "203.0.113.9", 11).is_none());
        // A subject whose bytes are those of the address is not the address.
        let octets = [198, 51, 100, 1];
        assert!(!held_subject(&scoring, &block, "203.0.113.9", &octets, 11).0);
        // To the end of the stage.
        assert!(held_subject(&scoring, &block, "203.0.113.9", b"alice", 10 + HOLD - 1).0);
        assert!(!held_subject(&scoring, &block, "203.0.113.9", b"alice", 10 + HOLD).0);
        // A policy without the node scores no subject and asks for none.
        let plain_block = super::kinds_tests::block(None, None);
        let scoring = started(&plain_block);
        let mut event = invalid("198.51.100.1");
        observe(&scoring, &plain_block, &mut event, alice, 10);
        assert!(event.scoring.unwrap().subject.is_none());
        assert!(!held_subject(&scoring, &plain_block, "203.0.113.9", b"alice", 11).0);
        let count = |by| scoring.counters.enforced.with_label_values(&["block", by]);
        assert_eq!(count("subject").get(), 0);
    }

    #[test]
    fn a_signal_feeds_the_kind_of_client_that_it_fired_for() {
        let both = Some(ScoringSubject { spares: false });
        let block = block(strikes(), both);
        let scoring = started(&block);
        let alice = Also {
            signature: 0,
            subject: Some(b"alice"),
            samples: &[],
            span: None,
        };
        // A signal of the subject adds to the subject alone.
        let mut event = fired("198.51.100.1", "subject");
        observe(&scoring, &block, &mut event, alice, 10);
        let record = event.scoring.unwrap();
        assert_eq!(record.score, Some(0));
        assert!(record.inputs.is_empty() && record.network.is_none());
        let subject = record.subject.unwrap();
        assert_eq!((subject.score, subject.inputs), (60, vec!["enumeration"]));
        // A signal of the address adds to the address alone.
        let mut event = fired("198.51.100.1", "ip");
        observe(&scoring, &block, &mut event, alice, 11);
        let record = event.scoring.unwrap();
        assert_eq!(
            (record.score, record.inputs.clone()),
            (Some(60), vec!["enumeration"])
        );
        assert_eq!(record.subject.unwrap().score, 60);
        assert!(record.network.is_none());
        // What the request did adds to all three.
        let mut event = invalid("198.51.100.1");
        observe(&scoring, &block, &mut event, alice, 12);
        let record = event.scoring.unwrap();
        assert_eq!(record.score, Some(160));
        assert_eq!(record.subject.unwrap().score, 160);
        assert_eq!(record.network.unwrap().score, 100);
    }

    #[test]
    fn spares_lets_a_subject_in_no_stage_go_on_from_a_held_address() {
        let block = block(strikes(), Some(ScoringSubject { spares: true }));
        let scoring = started(&block);
        // Somebody behind the address without a token puts it into a stage.
        let mut event = invalid("198.51.100.1");
        observe(&scoring, &block, &mut event, Also::default(), 10);
        assert!(held(&scoring, &block, "198.51.100.1", 11).is_some());
        // A person who is signed in goes on, and the record says why.
        let mut audit = plain("198.51.100.1");
        let client = ip("198.51.100.1");
        let gate = scoring.gate_subject(client, b"alice", &block, 11, None, &mut audit);
        assert!(gate.is_none());
        let spared = audit.scoring.clone().unwrap();
        assert!(spared.spared && !spared.enforced);
        let alice = Also {
            signature: 0,
            subject: Some(b"alice"),
            samples: &[],
            span: None,
        };
        observe(&scoring, &block, &mut audit, alice, 11);
        let record = audit.scoring.unwrap();
        assert!(record.spared && !record.enforced);
        // The address is still in its stage, and still held without a token.
        assert_eq!((record.stage, record.mode), (1, "enforce"));
        assert!(held(&scoring, &block, "198.51.100.1", 12).is_some());
        // A subject that goes on with it reaches a stage of its own.
        let mut audit = invalid("198.51.100.1");
        assert!(
            scoring
                .gate_subject(client, b"alice", &block, 12, None, &mut audit)
                .is_none()
        );
        observe(&scoring, &block, &mut audit, alice, 12);
        let (stopped, record) = held_subject(&scoring, &block, "198.51.100.1", b"alice", 13);
        assert!(stopped);
        assert_eq!(record.unwrap().by, Some("subject"));
        assert!(held_subject(&scoring, &block, "203.0.113.9", b"alice", 13).0);
        // Another subject behind the address still goes on.
        let (stopped, record) = held_subject(&scoring, &block, "198.51.100.1", b"bob", 13);
        assert!(!stopped && record.unwrap().spared);
        // From an address that nothing holds there is nothing to be spared
        // from, and the record says nothing.
        let (stopped, record) = held_subject(&scoring, &block, "203.0.113.9", b"bob", 13);
        assert!(!stopped && record.is_none());

        // Without `spares` the subject does not change what the address is
        // held for: the caller has asked the address first.
        let strict = super::kinds_tests::block(strikes(), Some(ScoringSubject { spares: false }));
        let scoring = started(&strict);
        let mut event = invalid("198.51.100.1");
        observe(&scoring, &strict, &mut event, Also::default(), 10);
        let (stopped, record) = held_subject(&scoring, &strict, "198.51.100.1", b"bob", 11);
        assert!(!stopped && record.is_none());
        assert!(held(&scoring, &strict, "198.51.100.1", 11).is_some());
    }

    #[test]
    fn spares_also_spares_from_a_network_that_is_held_as_a_whole() {
        let network = Some(ScoringNetwork { whole: true });
        let block = block(network, Some(ScoringSubject { spares: true }));
        let scoring = started(&block);
        hostile(&scoring, &block);
        assert!(held(&scoring, &block, "198.51.100.50", 12).is_some());
        let (stopped, record) = held_subject(&scoring, &block, "198.51.100.50", b"carol", 12);
        assert!(!stopped && record.unwrap().spared);
    }

    #[test]
    fn a_request_that_did_nothing_gives_its_network_and_its_subject_no_slot() {
        let block = block(strikes(), Some(ScoringSubject { spares: true }));
        let scoring = started(&block);
        let used = || scoring.state.load().as_ref().unwrap().table.stats().used;
        // A hundred subjects from a hundred networks, and nothing happened:
        // one slot for each address and none for the rest.
        for at in 0..100u8 {
            let name = [b's', at];
            let also = Also {
                signature: 0,
                subject: Some(&name),
                samples: &["enumeration"],
                span: None,
            };
            let mut event = plain(&format!("203.0.{at}.1"));
            observe(&scoring, &block, &mut event, also, 10);
            assert!(event.scoring.is_none());
        }
        assert_eq!(used(), 100);
        // An input gives each of the three a slot.
        let also = Also {
            signature: 0,
            subject: Some(b"dave"),
            samples: &[],
            span: None,
        };
        let mut event = invalid("192.0.2.1");
        observe(&scoring, &block, &mut event, also, 11);
        assert_eq!(used(), 103);
        // An input without a weight gives none.
        let mut event = plain("192.0.9.1");
        scoring.observe_as(&block, &[], &mut event, true, also, 12);
        assert_eq!(used(), 104);
    }

    #[test]
    fn the_record_stays_small_and_names_no_one() {
        let reason = "R".repeat(64);
        let every: Vec<&'static str> = ScoringInputId::ALL
            .into_iter()
            .map(|id| id.name())
            .collect();
        let signals = names(signal_bits());
        assert_eq!(signals.len(), 12);
        let other = || ScoringOther {
            score: 1_000,
            stage: 4,
            action: Some("challenge"),
            reason: Some(reason.clone()),
            inputs: signals.clone(),
        };
        // What the guide says: 350 bytes for each of the two, and 1550
        // without them when every input fired and fed, the request was of a
        // campaign, its client had the rhythm, a stage held it for the
        // longest that one can and another asked it for work.
        let size = serde_json::to_string(&other()).unwrap().len();
        assert!(size <= 350, "{size}");
        let record = ScoringRecord {
            mode: "enforce",
            score: Some(1_000),
            stage: 4,
            action: Some("challenge"),
            reason: Some(reason.clone()),
            inputs: every.clone(),
            fed: every,
            enforced: true,
            by: Some("network"),
            spared: true,
            subject: None,
            network: None,
            campaign: Some(CampaignRecord {
                clients: 250,
                samples: u32::MAX,
                share: 100,
            }),
            rhythm: Some(RhythmRecord {
                run: 1_023,
                varied: 1_023,
                pause_ms: 600_000,
            }),
            slowed_ms: Some(30_000),
            slow: None,
            worked: Some("invalid"),
            work: None,
        };
        let alone = serde_json::to_string(&record).unwrap().len();
        assert!(alone <= 1550, "{alone}");
        let full = ScoringRecord {
            subject: Some(other()),
            network: Some(other()),
            ..record
        };
        let text = serde_json::to_string(&full).unwrap();
        assert!(text.len() <= alone + 2 * 350 + 30, "{}", text.len());
        // A record of a policy without the nodes is what it was.
        let mut event = invalid("198.51.100.1");
        let plain_block = block(None, None);
        let scoring = started(&plain_block);
        observe(&scoring, &plain_block, &mut event, Also::default(), 10);
        assert_eq!(
            serde_json::to_string(&event.scoring).unwrap(),
            r#"{"mode":"enforce","score":100,"stage":1,"action":"block","reason":"SCORE_BLOCK","inputs":["strict-http"],"fed":["strict-http"]}"#
        );
    }
}

#[cfg(test)]
mod enforce_tests {
    use super::*;
    use crate::ListenerMode;
    use serde_json::json;

    fn policy(mode: &str, weight: u8) -> CompiledPolicy {
        serde_json::from_value(json!({
            "schema_version": 1, "trust": [], "routes": [], "rules": [], "exceptions": [],
            "scoring": {
                "mode": mode,
                "half_life_ticks": 6000,
                "inputs": [{"id": "rule-block", "weight": weight}],
                "stages": [
                    {"enter": 100, "leave": 40, "action": {"type": "detect"}, "reason": "SCORE_WATCH"},
                    {"enter": 300, "leave": 100,
                     "action": {"type": "block", "status": 429, "hold_ticks": 600},
                     "reason": "SCORE_BLOCK"}
                ]
            }
        }))
        .unwrap()
    }

    fn scoring(cells: u32) -> Scoring {
        Scoring::new(cells, &Metrics::new().unwrap()).unwrap()
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    /// A request of `client` that a rule refused.
    fn refused(client: IpAddr) -> AuditRecord {
        let mut record = AuditRecord::start(ListenerMode::Gateway, client, "p".into());
        record.decision = "block";
        record.matched = vec!["rule".into()];
        record
    }

    fn clean(client: IpAddr) -> AuditRecord {
        let mut record = AuditRecord::start(ListenerMode::Gateway, client, "p".into());
        record.decision = "allow";
        record
    }

    /// Feeds `count` refused requests of the client at `now`.
    fn feed(s: &Scoring, block: &Block, client: IpAddr, count: usize, now: Tick) -> AuditRecord {
        let mut last = refused(client);
        for _ in 0..count {
            last = refused(client);
            s.observe(block, &[], &mut last, false, now);
        }
        last
    }

    fn gate(s: &Scoring, block: &Block, client: IpAddr, now: Tick) -> Option<Decision> {
        let mut record = clean(client);
        s.gate(client, block, now, None, &mut record)
    }

    fn table(s: &Scoring, event: &str) -> u64 {
        s.counters.table.with_label_values(&[event]).get()
    }

    #[test]
    fn a_client_is_blocked_at_its_stage_and_let_through_at_the_hold_and_not_before_or_after() {
        let (s, p) = (scoring(4096), policy("enforce", 100));
        let block = p.scoring.as_ref().unwrap();
        s.retain(&p);
        let client = ip("203.0.113.9");
        assert!(gate(&s, block, client, 0).is_none());
        let after = feed(&s, block, client, 3, 0);
        let record = after.scoring.unwrap();
        assert_eq!(
            (record.stage, record.score, record.enforced),
            (2, Some(300), false)
        );
        let decision = gate(&s, block, client, 1).expect("held by stage 2");
        assert_eq!(decision.action, Action::Block { status: 429 });
        assert_eq!(decision.reasons[0].as_str(), "SCORE_BLOCK");
        // Until the last tick of the hold, and not on the tick that ends it.
        assert!(gate(&s, block, client, 599).is_some());
        assert!(gate(&s, block, client, 600).is_none());
        assert!(gate(&s, block, client, 601).is_none());
        // Others are not held, near or far.
        for other in ["203.0.113.10", "203.0.112.9", "198.51.100.1", "2001:db8::9"] {
            assert!(gate(&s, block, ip(other), 1).is_none(), "{other}");
        }
    }

    #[test]
    fn a_refusal_adds_no_score_and_the_stage_ends_one_step_down() {
        let (s, p) = (scoring(4096), policy("enforce", 100));
        let block = p.scoring.as_ref().unwrap();
        s.retain(&p);
        let client = ip("203.0.113.9");
        feed(&s, block, client, 3, 0);
        // 50 requests that the stage refuses: each is a local answer with the
        // field of the stage, and none is counted.
        for tick in 1..=50 {
            let mut record = refused(client);
            let decision = s.gate(client, block, tick, None, &mut record).unwrap();
            record.decision = "block";
            record.reasons = vec![decision.reasons[0].as_str().to_owned()];
            s.observe(block, &[], &mut record, false, tick);
            let scoring = record.scoring.unwrap();
            assert!(scoring.enforced && scoring.score.is_none(), "{tick}");
        }
        // The first request after the hold sees a score of at most the
        // leave level of the stage (100), not the 300 plus 50 refusals.
        let mut record = clean(client);
        s.observe(block, &[], &mut record, false, 700);
        let scoring = record.scoring.unwrap();
        assert!(scoring.score.unwrap() <= 100, "{:?}", scoring.score);
        assert_eq!(scoring.stage, 1);
        assert!(gate(&s, block, client, 701).is_none());
    }

    #[test]
    fn a_client_that_the_table_never_scored_is_never_blocked() {
        let (s, p) = (scoring(256), policy("enforce", 100));
        let block = p.scoring.as_ref().unwrap();
        s.retain(&p);
        feed(&s, block, ip("203.0.113.9"), 3, 0);
        // A fixed set of strangers: a keyed hash gives each run other keys,
        // and a set of this size has no chance of a tag clash.
        for i in 0..20_000u32 {
            let stranger = IpAddr::from(std::net::Ipv4Addr::from(0x0a00_0000 + i * 7));
            assert!(gate(&s, block, stranger, 1).is_none(), "{stranger}");
        }
        assert!(gate(&s, block, ip("203.0.113.9"), 1).is_some());
    }

    #[test]
    fn a_full_table_pins_a_blocked_client_and_blocks_nobody_by_accident() {
        // 256 slots in all: 64 shards of one bucket of four.
        let (s, p) = (scoring(256), policy("enforce", 100));
        let block = p.scoring.as_ref().unwrap();
        s.retain(&p);
        let held = ip("203.0.113.9");
        feed(&s, block, held, 3, 0);
        // A flood of clients that each make one request: they take and
        // lose slots in turn. None gets a stage.
        for i in 0..5_000u32 {
            let client = IpAddr::from(std::net::Ipv4Addr::from(0x6400_0000 + i));
            let record = feed(&s, block, client, 1, 10);
            assert!(
                record.scoring.as_ref().is_none_or(|r| r.stage <= 1),
                "{client}"
            );
            assert!(gate(&s, block, client, 11).is_none(), "{client}");
        }
        assert!(table(&s, "evicted") > 0);
        // The client that holds a stage kept its slot and its stage.
        assert!(gate(&s, block, held, 11).is_some());
        let mut record = clean(held);
        s.observe(block, &[], &mut record, false, 12);
        assert_eq!(record.scoring.unwrap().stage, 2);
        // Many clients that reach the stage fill the table with pinned
        // slots. Those that come after have no place: they are counted as
        // refused, are not scored, and are not blocked.
        let mut refused_clients = Vec::new();
        for i in 0..4_000u32 {
            let client = IpAddr::from(std::net::Ipv4Addr::from(0x6440_0000 + i));
            let before = table(&s, "refused");
            let record = feed(&s, block, client, 3, 20);
            if table(&s, "refused") > before {
                refused_clients.push((client, record));
            }
        }
        assert!(table(&s, "refused") > 0, "no bucket was pinned whole");
        for (client, record) in refused_clients {
            assert!(record.scoring.is_none(), "{client}: nothing was kept");
            assert!(gate(&s, block, client, 21).is_none(), "{client}");
        }
        // The board has one entry for each of 256 cells, and thousands of
        // clients wrote theirs: the entry of the held client may be taken.
        // Then one request of it goes through, is counted by its slot (which
        // never left) and writes the hold again.
        if gate(&s, block, held, 21).is_none() {
            let mut record = refused(held);
            s.observe(block, &[], &mut record, false, 21);
            assert_eq!(record.scoring.unwrap().stage, 2);
        }
        assert!(gate(&s, block, held, 22).is_some());
    }

    #[test]
    fn a_client_is_the_ipv4_address_or_the_64_of_its_ipv6_address() {
        let (s, p) = (scoring(4096), policy("enforce", 100));
        let block = p.scoring.as_ref().unwrap();
        s.retain(&p);
        feed(&s, block, ip("203.0.113.9"), 3, 0);
        feed(&s, block, ip("2001:db8:1:2::1"), 3, 0);
        for held in [
            "::ffff:203.0.113.9",
            "203.0.113.9",
            "2001:db8:1:2:ffff::9",
            "2001:db8:1:2::",
        ] {
            assert!(gate(&s, block, ip(held), 1).is_some(), "{held}");
        }
        for free in [
            "::ffff:203.0.113.8",
            "2001:db8:1:3::1",
            "2001:db8:1:1:ffff::1",
            "203.0.113.10",
        ] {
            assert!(gate(&s, block, ip(free), 1).is_none(), "{free}");
        }
    }

    #[test]
    fn shadow_never_changes_an_answer_and_a_switch_to_enforce_keeps_the_scores() {
        let (s, shadow) = (scoring(4096), policy("shadow", 100));
        let block = shadow.scoring.as_ref().unwrap();
        s.retain(&shadow);
        let client = ip("203.0.113.9");
        let record = feed(&s, block, client, 3, 0).scoring.unwrap();
        assert_eq!(
            (record.mode, record.action, record.stage),
            ("shadow", Some("block"), 2)
        );
        assert!(!record.enforced);
        assert!(gate(&s, block, client, 1).is_none());
        // The same plan in enforce keeps every slot and the board.
        let enforce = policy("enforce", 100);
        let block = enforce.scoring.as_ref().unwrap();
        s.retain(&enforce);
        assert!(gate(&s, block, client, 2).is_some());
        // A weight that changes starts again with an empty table.
        let heavier = policy("enforce", 99);
        let block = heavier.scoring.as_ref().unwrap();
        s.retain(&heavier);
        assert!(gate(&s, block, client, 3).is_none());
        // And a policy without the block has no table at all.
        let mut none = policy("enforce", 100);
        none.scoring = None;
        s.retain(&none);
        assert!(!s.active());
        let block = enforce.scoring.as_ref().unwrap();
        assert!(gate(&s, block, client, 4).is_none());
        let mut record = refused(client);
        s.observe(block, &[], &mut record, false, 5);
        assert!(record.scoring.is_none());
    }

    #[test]
    fn a_clock_that_goes_back_or_wraps_never_panics_and_never_holds_longer_than_the_hold() {
        let (s, p) = (scoring(4096), policy("enforce", 100));
        let block = p.scoring.as_ref().unwrap();
        s.retain(&p);
        let client = ip("203.0.113.9");
        feed(&s, block, client, 3, 10_000);
        // Ticks that went back count as no movement.
        let mut record = refused(client);
        s.observe(block, &[], &mut record, false, 9_000);
        assert!(gate(&s, block, client, 9_500).is_some());
        assert!(gate(&s, block, client, 10_600).is_none());
        // Near the end of the range.
        let late = ip("203.0.113.77");
        feed(&s, block, late, 3, u32::MAX - 100);
        assert!(gate(&s, block, late, u32::MAX - 50).is_some());
        assert!(
            gate(&s, block, late, 0).is_none(),
            "after a wrap the hold is over"
        );
        let mut record = clean(late);
        s.observe(block, &[], &mut record, false, 5);
    }

    #[test]
    fn the_inputs_come_from_what_the_request_path_decided() {
        let client = ip("203.0.113.9");
        let record = |decision: &'static str, reasons: &[&str], matched: bool| {
            let mut r = AuditRecord::start(ListenerMode::Gateway, client, "p".into());
            r.decision = decision;
            r.reasons = reasons.iter().map(|s| (*s).to_owned()).collect();
            r.matched = if matched { vec!["rule".into()] } else { vec![] };
            r
        };
        let bit = |id: ScoringInputId| (1 as Inputs) << id as usize;
        let rule = record("block", &["RULE_X"], true);
        assert_eq!(inputs_of(&rule, false), bit(ScoringInputId::RuleBlock));
        // A rate limit is no rule block, and a rule that only matched in
        // shadow, or let the request through, is no input.
        assert_eq!(inputs_of(&rule, true), bit(ScoringInputId::RateLimited));
        assert_eq!(inputs_of(&record("allow", &["RULE_X"], true), false), 0);
        let crs = record("block", &[arkgate_engine::eval::REASON_CRS_SCORE], true);
        assert_eq!(inputs_of(&crs, false), bit(ScoringInputId::CrsBlock));
        assert_eq!(
            inputs_of(
                &record("allow", &[arkgate_engine::eval::REASON_CRS_SCORE], true),
                false
            ),
            0
        );
        assert_eq!(
            inputs_of(&record("divert", &["TRAP"], false), false),
            bit(ScoringInputId::Honeypot)
        );
        assert_eq!(
            inputs_of(&record("block", &["INVALID_HTTP"], false), false),
            bit(ScoringInputId::StrictHttp)
        );
        assert_eq!(inputs_of(&record("allow", &[], false), false), 0);
        let mut flow = record("block", &["FLOW_X"], false);
        flow.flow = Some(crate::FlowRecord {
            id: "f".into(),
            step: "s".into(),
            mode: "enforce",
            verdict: "reject",
            cause: None,
            completed: false,
            journey: None,
            decoy: false,
        });
        assert_eq!(inputs_of(&flow, false), bit(ScoringInputId::FlowRefused));
    }

    /// What kind of refusal a flow gave. The causes are the
    /// labels of the audit record, all of them.
    #[test]
    fn a_refusal_of_a_flow_says_what_kind_it_was() {
        let client = ip("203.0.113.9");
        let record = |verdict: &'static str, cause: Option<&'static str>| {
            let mut r = AuditRecord::start(ListenerMode::Gateway, client, "p".into());
            r.decision = "block";
            r.flow = Some(crate::FlowRecord {
                id: "f".into(),
                step: "s".into(),
                mode: "enforce",
                verdict,
                cause,
                completed: false,
                journey: None,
                decoy: false,
            });
            r
        };
        let bit = |id: ScoringInputId| (1 as Inputs) << id as usize;
        let refused = bit(ScoringInputId::FlowRefused);
        for (cause, kind) in [
            ("forged", Some(ScoringInputId::FlowForged)),
            ("actor", Some(ScoringInputId::FlowForged)),
            ("out-of-sequence", Some(ScoringInputId::FlowSkipped)),
            ("no-journey", Some(ScoringInputId::FlowSkipped)),
            ("repeated", Some(ScoringInputId::FlowReplayed)),
            ("ended", Some(ScoringInputId::FlowReplayed)),
            ("exhausted", Some(ScoringInputId::FlowReplayed)),
            ("too-early", Some(ScoringInputId::FlowRushed)),
            ("mismatch", Some(ScoringInputId::FlowTampered)),
            ("outside", Some(ScoringInputId::FlowOutside)),
            // A person who comes back late and a policy that changed.
            ("expired", None),
            ("shape", None),
            ("too-late", None),
            ("locked", None),
        ] {
            let expected = refused | kind.map_or(0, bit);
            assert_eq!(
                inputs_of(&record("reject", Some(cause)), false),
                expected,
                "{cause}"
            );
            // Only a refusal is an input: the same label on a request that
            // passed says nothing.
            assert_eq!(inputs_of(&record("pass", Some(cause)), false), 0, "{cause}");
        }
        // The store was away. That says nothing about the client: no input
        // at all, also not the one of a refusal.
        let away = record("reject", Some(crate::flow::CAUSE_STORE));
        assert_eq!(crate::flow::CAUSE_STORE, "store");
        assert_eq!(inputs_of(&away, false), 0);
        // A cause that this build does not know is a refusal without a kind.
        assert_eq!(inputs_of(&record("reject", Some("new")), false), refused);
        // The six kinds are six inputs, and none is the one of a refusal.
        let kinds = [
            ScoringInputId::FlowForged,
            ScoringInputId::FlowSkipped,
            ScoringInputId::FlowReplayed,
            ScoringInputId::FlowRushed,
            ScoringInputId::FlowTampered,
            ScoringInputId::FlowOutside,
        ];
        let all = kinds.iter().fold(0, |mask: Inputs, id| mask | bit(*id));
        assert_eq!(all.count_ones(), 6);
        assert_eq!(all & refused, 0);
    }
}

/// What the replicas of a proxy tell each other of a score.
#[cfg(test)]
mod shared_tests {
    use super::*;
    use arkgate_engine::{
        decision::ReasonCode,
        scoring::{ScoringInput, ScoringNetwork, ScoringStage, ScoringSubject},
    };

    /// `strict-http` at 60 and `enumeration` at 60, and one stage that
    /// blocks from 100 for a minute: two inputs enter it.
    fn block() -> Block {
        let input = |id, weight| ScoringInput { id, weight };
        Block {
            mode: Mode::Enforce,
            half_life_ticks: 6_000,
            inputs: vec![
                input(ScoringInputId::StrictHttp, 60),
                input(ScoringInputId::Enumeration, 60),
            ],
            stages: vec![ScoringStage {
                enter: 100,
                leave: 10,
                action: ScoringAction::Block {
                    status: 429,
                    hold_ticks: 600,
                },
                reason: ReasonCode::new("SCORE_BLOCK").unwrap(),
            }],
            subject: Some(ScoringSubject { spares: false }),
            network: Some(ScoringNetwork { whole: false }),
            global: true,
            campaign: None,
            rhythm: None,
        }
    }

    /// A replica of a fleet with the key that all of them have.
    fn replica(block: &Block) -> Scoring {
        let scoring = Scoring::shared(1_024, &Metrics::new().unwrap(), [7; 16]).unwrap();
        scoring.retain(&CompiledPolicy {
            schema_version: 1,
            trust: Vec::new(),
            routes: Vec::new(),
            rules: Vec::new(),
            exceptions: Vec::new(),
            crs: None,
            behavior: None,
            scoring: Some(block.clone()),
            flows: Vec::new(),
            ..CompiledPolicy::default()
        });
        scoring
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    /// A request that the HTTP check refused: an input of its own.
    fn invalid(client: &str) -> AuditRecord {
        let mut event = AuditRecord::start(crate::ListenerMode::Waf, ip(client), "p".into());
        event.client = ip(client);
        event.reasons = vec!["INVALID_HTTP".into()];
        event
    }

    fn held(scoring: &Scoring, block: &Block, client: &str, now: Tick) -> bool {
        let mut audit = invalid(client);
        scoring
            .gate(ip(client), block, now, None, &mut audit)
            .is_some()
    }

    fn used(scoring: &Scoring) -> u64 {
        scoring.state.load().as_ref().unwrap().table.stats().used
    }

    const STRICT: Inputs = 1 << ScoringInputId::StrictHttp as usize;
    const ENUMERATION: Inputs = 1 << ScoringInputId::Enumeration as usize;

    #[test]
    fn a_client_that_spreads_its_requests_is_held_by_every_replica() {
        let block = block();
        let (a, b) = (replica(&block), replica(&block));
        let client = "198.51.100.5";
        // One refused request on each replica. Neither has two of them,
        // and with the word of the other one each has a score of 120.
        let mut event = invalid(client);
        let also = Also {
            signature: 0,
            subject: Some(b"alice"),
            samples: &[],
            span: None,
        };
        let first = a
            .observe_as(&block, &[], &mut event, false, also, 10)
            .unwrap();
        assert_eq!(
            event.scoring.as_ref().map(|s| (s.score, s.stage)),
            Some((Some(60), 0))
        );
        // The keys are the ones of every replica, and none is zero.
        assert_eq!(first.keys[0], b.keyer.key(ip(client)));
        assert_eq!(first.keys[1], b.keyer.network(ip(client)));
        assert_eq!(first.keys[2], b.keyer.subject(b"alice"));
        assert_eq!(first.inputs, [STRICT; 3]);
        b.learn(&block, &first, 10);
        assert!(!held(&b, &block, client, 10));

        let mut event = invalid(client);
        let second = b
            .observe_as(&block, &[], &mut event, false, also, 11)
            .unwrap();
        assert_eq!(
            event.scoring.as_ref().map(|s| (s.score, s.stage)),
            Some((Some(120), 1))
        );
        assert!(held(&b, &block, client, 12));
        assert!(!held(&a, &block, client, 12));
        a.learn(&block, &second, 11);
        assert!(held(&a, &block, client, 12));
        // The subject is held with it, from any address.
        let mut audit = invalid("203.0.113.1");
        let other = ip("203.0.113.1");
        assert!(
            a.gate_subject(other, b"alice", &block, 12, None, &mut audit)
                .is_some()
        );
        // Another client of neither.
        assert!(!held(&a, &block, "198.51.100.6", 12));
    }

    #[test]
    fn a_record_that_feeds_no_score_takes_no_place() {
        let block = block();
        let scoring = replica(&block);
        let keys = [5, 6, 7];
        // No input, and an input that the policy gives no weight.
        let none = Scored {
            keys,
            ..Scored::default()
        };
        scoring.learn(&block, &none, 10);
        let honeypot = 1 << ScoringInputId::Honeypot as usize;
        let unweighted = Scored {
            keys,
            inputs: [honeypot; 3],
            again: honeypot,
        };
        scoring.learn(&block, &unweighted, 10);
        assert_eq!(used(&scoring), 0);
        // A record without the key of an address counts for nobody.
        let nobody = Scored {
            keys: [0, 6, 7],
            inputs: [STRICT; 3],
            again: 0,
        };
        scoring.learn(&block, &nobody, 10);
        assert_eq!(used(&scoring), 0);
        // With an input: the address, its network and its subject.
        let fed = Scored {
            keys,
            inputs: [STRICT; 3],
            again: 0,
        };
        scoring.learn(&block, &fed, 10);
        assert_eq!(used(&scoring), 3);
        // A policy that scores the address alone leaves the others out.
        let mut narrow = block.clone();
        (narrow.network, narrow.subject) = (None, None);
        let scoring = replica(&narrow);
        scoring.learn(&narrow, &fed, 10);
        assert_eq!(used(&scoring), 1);
        // A process without the block has no table.
        let scoring = Scoring::shared(1_024, &Metrics::new().unwrap(), [7; 16]).unwrap();
        scoring.learn(&block, &fed, 10);
        assert!(!scoring.active());
    }

    #[test]
    fn a_request_that_is_not_scored_is_not_told() {
        let block = block();
        let scoring = replica(&block);
        // The address of a trusted ingress.
        let trust = [Ingress {
            id: "edge".into(),
            peer_cidrs: vec!["192.0.2.0/24".parse().unwrap()],
            mtls_required: false,
            client_ip: arkgate_engine::ir::ClientIpSource::Header {
                name: "x-edge-ip".into(),
            },
        }];
        let mut event = invalid("192.0.2.1");
        let also = Also::default();
        assert_eq!(
            scoring.observe_as(&block, &trust, &mut event, false, also, 10),
            None
        );
        // A request that a stage refused.
        let mut event = invalid("198.51.100.5");
        event.scoring = Some(ScoringRecord {
            enforced: true,
            ..ScoringRecord::spared("enforce")
        });
        assert_eq!(
            scoring.observe_as(&block, &[], &mut event, false, also, 10),
            None
        );
        // A request that did nothing is told of with no input: the caller
        // leaves such a record out.
        let mut event = invalid("198.51.100.5");
        event.reasons.clear();
        let plain = scoring
            .observe_as(&block, &[], &mut event, false, also, 10)
            .unwrap();
        assert_eq!((plain.inputs, plain.again), ([0; 3], 0));
        assert_eq!(plain.keys[2], 0);
    }

    #[test]
    fn the_signals_of_a_mask_are_the_inputs_of_their_names() {
        assert_eq!(inputs_of_signals(0), 0);
        let enumeration = 1 << arkgate_engine::ir::BehaviorSignalId::Enumeration as usize;
        assert_eq!(inputs_of_signals(enumeration), ENUMERATION);
        // Every signal has an input of its name, and no two share one.
        assert_eq!(inputs_of_signals(u16::MAX), signal_bits());
        assert_eq!(signal_bits().count_ones(), 12);
        for at in 0..12 {
            assert_eq!(inputs_of_signals(1 << at).count_ones(), 1, "{at}");
        }
        // What is told of without the signals has none of them.
        let all: Inputs = (1 << INPUTS) - 1;
        assert_eq!(without_signals(all), all & !signal_bits());
        assert_eq!(without_signals(STRICT | ENUMERATION), STRICT);
    }

    #[test]
    fn an_address_that_does_again_what_its_network_is_held_for_is_held_on_every_replica() {
        let block = block();
        let (a, b) = (replica(&block), replica(&block));
        // Two addresses of one network, each refused once on the first
        // replica: the network has 120 and is in the stage, and neither
        // address is.
        let mut told = Vec::new();
        for client in ["198.51.100.5", "198.51.100.6"] {
            let mut event = invalid(client);
            let also = Also::default();
            told.push(
                a.observe_as(&block, &[], &mut event, false, also, 10)
                    .unwrap(),
            );
        }
        for scored in &told {
            b.learn(&block, scored, 10);
        }
        // A third address of the network that is refused once, on the
        // other replica: the stage of the network holds it there.
        let third = "198.51.100.7";
        assert!(!held(&b, &block, third, 11));
        let mut event = invalid(third);
        let also = Also::default();
        let scored = b
            .observe_as(&block, &[], &mut event, false, also, 11)
            .unwrap();
        assert!(held(&b, &block, third, 12));
        // And on the first one, once it hears of that request.
        assert!(!held(&a, &block, third, 12));
        a.learn(&block, &scored, 11);
        assert!(held(&a, &block, third, 12));
        // A neighbour that did nothing goes on, on both.
        for scoring in [&a, &b] {
            assert!(!held(scoring, &block, "198.51.100.8", 12));
        }
    }
}

/// Campaigns.
#[cfg(test)]
mod campaign_tests {
    use super::*;
    use arkgate_engine::{
        decision::ReasonCode,
        scoring::{ScoringInput, ScoringStage},
    };
    use pingora::http::RequestHeader;

    /// `strict-http` at 10, a limit at 10 and a campaign at 100, with one
    /// stage that blocks from 100: an address needs ten refusals alone and
    /// one as a part of a campaign. A campaign is three addresses and six
    /// requests with an input that are half of all, in ten minutes.
    fn block() -> Block {
        let input = |id, weight| ScoringInput { id, weight };
        Block {
            mode: Mode::Enforce,
            half_life_ticks: 6_000,
            inputs: vec![
                input(ScoringInputId::RateLimited, 10),
                input(ScoringInputId::StrictHttp, 10),
                input(ScoringInputId::Campaign, 100),
            ],
            stages: vec![ScoringStage {
                enter: 100,
                leave: 10,
                action: ScoringAction::Block {
                    status: 429,
                    hold_ticks: 600,
                },
                reason: ReasonCode::new("SCORE_BLOCK").unwrap(),
            }],
            subject: None,
            network: None,
            global: false,
            campaign: Some(ScoringCampaign {
                window_ticks: 6_000,
                clients: 3,
                min_samples: 6,
                share: 50,
            }),
            rhythm: None,
        }
    }

    fn policy(block: &Block) -> CompiledPolicy {
        CompiledPolicy {
            schema_version: 1,
            scoring: Some(block.clone()),
            ..CompiledPolicy::default()
        }
    }

    fn started(block: &Block) -> Scoring {
        let scoring = Scoring::new(1_024, &Metrics::new().unwrap()).unwrap();
        scoring.retain(&policy(block));
        scoring
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn plain(client: &str) -> AuditRecord {
        let mut event = AuditRecord::start(crate::ListenerMode::Waf, ip(client), "p".into());
        event.client = ip(client);
        event
    }

    fn invalid(client: &str) -> AuditRecord {
        let mut event = plain(client);
        event.reasons = vec!["INVALID_HTTP".into()];
        event
    }

    /// One finished request with a signature, and its record.
    fn sent(
        scoring: &Scoring,
        block: &Block,
        mut event: AuditRecord,
        signature: u64,
        limited: bool,
    ) -> Option<ScoringRecord> {
        let also = Also {
            signature,
            ..Also::default()
        };
        scoring.observe_as(block, &[], &mut event, limited, also, 10);
        event.scoring
    }

    fn held(scoring: &Scoring, block: &Block, client: &str) -> bool {
        let mut audit = plain(client);
        scoring
            .gate(ip(client), block, 11, None, &mut audit)
            .is_some()
    }

    fn request(headers: &[(&'static str, &str)]) -> RequestHeader {
        let mut request = RequestHeader::build("GET", b"/", None).unwrap();
        for (name, value) in headers {
            request.append_header(*name, *value).unwrap();
        }
        request
    }

    const SCRIPT: [(&str, &str); 4] = [
        ("host", "shop.example.com"),
        ("user-agent", "synthetic-client/1.0"),
        ("accept-encoding", "gzip, deflate"),
        ("accept", "*/*"),
    ];

    #[test]
    fn a_signature_is_of_the_program_and_not_of_the_request() {
        let scoring = started(&block());
        let usual = scoring.signature(&request(&SCRIPT));
        assert_ne!(usual, 0);
        assert_eq!(usual, scoring.signature(&request(&SCRIPT)));
        // What changes between two requests of one program is no part of
        // it: the path, a cookie, a body, a token, where it came from and
        // a header that only this application knows.
        let mut other = RequestHeader::build("POST", b"/v1/orders?id=7", None).unwrap();
        for (name, value) in [
            ("cookie", "session=synthetic"),
            ("host", "shop.example.com"),
            ("content-type", "application/json"),
            ("user-agent", "synthetic-client/1.0"),
            ("authorization", "Bearer synthetic"),
            ("accept-encoding", "gzip, deflate"),
            ("content-length", "2"),
            ("referer", "https://shop.example.com/"),
            ("accept", "*/*"),
            ("x-request-id", "7"),
        ] {
            other.append_header(name, value).unwrap();
        }
        assert_eq!(scoring.signature(&other), usual);
        // Another program: another name, another order of the same
        // headers, one header more, one less, and another version.
        let named = SCRIPT.map(|(name, value)| match name {
            "user-agent" => (name, "synthetic-client/1.1"),
            _ => (name, value),
        });
        assert_ne!(scoring.signature(&request(&named)), usual);
        let mut turned = SCRIPT;
        turned.swap(2, 3);
        assert_ne!(scoring.signature(&request(&turned)), usual);
        let mut more = SCRIPT.to_vec();
        more.push(("accept-language", "en"));
        assert_ne!(scoring.signature(&request(&more)), usual);
        assert_ne!(scoring.signature(&request(&SCRIPT[..3])), usual);
        let mut newer = request(&SCRIPT);
        newer.set_version(pingora::http::Version::HTTP_2);
        assert_ne!(scoring.signature(&newer), usual);
        // A request without any header has a signature too.
        assert_ne!(scoring.signature(&request(&[])), 0);
        // A value that is longer than what counts is its start, and the
        // work has a bound whatever a client sends.
        let long = "a".repeat(4_096);
        let longer = "a".repeat(8_192);
        let with = |agent: &str| scoring.signature(&request(&[("user-agent", agent)]));
        assert_eq!(with(&long), with(&longer));
        assert_ne!(with(&long), with("a"));
        // Two processes do not share a signature, and two replicas with
        // the key of a fleet do.
        assert_ne!(started(&block()).signature(&request(&SCRIPT)), usual);
        let replica = || Scoring::shared(1_024, &Metrics::new().unwrap(), [7; 16]).unwrap();
        let (one, two) = (replica(), replica());
        assert_eq!(
            one.signature(&request(&SCRIPT)),
            two.signature(&request(&SCRIPT))
        );
    }

    #[test]
    fn a_program_from_many_addresses_is_held_at_its_first_refusal() {
        let block = block();
        let scoring = started(&block);
        // Five refusals from five addresses: each has ten points, and the
        // sixth request with an input makes them a campaign.
        for at in 1..=5 {
            let record = sent(
                &scoring,
                &block,
                invalid(&format!("198.51.{at}.1")),
                77,
                false,
            );
            let record = record.unwrap();
            assert_eq!(
                (record.score, record.inputs),
                (Some(10), vec!["strict-http"])
            );
            assert_eq!(record.campaign, None);
        }
        let record = sent(&scoring, &block, invalid("198.51.6.1"), 77, false).unwrap();
        assert_eq!(record.inputs, ["strict-http", "campaign"]);
        assert_eq!((record.score, record.stage), (Some(110), 1));
        let seen = record.campaign.unwrap();
        assert_eq!((seen.samples, seen.share), (6, 100));
        assert!((3..=6).contains(&seen.clients), "{seen:?}");
        assert!(held(&scoring, &block, "198.51.6.1"));
        // The addresses before it did nothing since and are not held.
        assert!(!held(&scoring, &block, "198.51.1.1"));
        // A new address of the program is held at its first refusal.
        assert!(sent(&scoring, &block, invalid("198.51.7.1"), 77, false).is_some());
        assert!(held(&scoring, &block, "198.51.7.1"));
        // A request of the program that did nothing adds nothing, from a
        // new address or from one that was counted.
        assert_eq!(sent(&scoring, &block, plain("198.51.8.1"), 77, false), None);
        assert!(!held(&scoring, &block, "198.51.8.1"));
        // Another program that is refused once has its ten points.
        let record = sent(&scoring, &block, invalid("198.51.9.1"), 78, false).unwrap();
        assert_eq!(
            (record.score, record.inputs),
            (Some(10), vec!["strict-http"])
        );
        assert!(!held(&scoring, &block, "198.51.9.1"));
        // And a request without a signature is counted for no program.
        let record = sent(&scoring, &block, invalid("198.51.10.1"), 0, false).unwrap();
        assert_eq!(record.inputs, ["strict-http"]);
    }

    #[test]
    fn a_program_that_many_use_well_is_no_campaign() {
        let block = block();
        let scoring = started(&block);
        // The first refusal gives the signature its place. Then twenty
        // requests that did nothing and six refusals from six addresses:
        // seven of 27, and not the half.
        assert!(sent(&scoring, &block, invalid("198.51.1.1"), 77, false).is_some());
        for at in 0..20 {
            sent(
                &scoring,
                &block,
                plain(&format!("203.0.113.{at}")),
                77,
                false,
            );
        }
        for at in 2..=7 {
            let record = sent(
                &scoring,
                &block,
                invalid(&format!("198.51.{at}.1")),
                77,
                false,
            );
            assert_eq!(record.unwrap().inputs, ["strict-http"], "{at}");
        }
    }

    #[test]
    fn a_limit_makes_no_campaign() {
        let block = block();
        let scoring = started(&block);
        // The clients of one program reach a limit together when the
        // application is slow. That is no campaign, however many they are.
        for at in 1..=40 {
            let record = sent(&scoring, &block, plain(&format!("198.51.{at}.1")), 77, true);
            assert_eq!(record.unwrap().inputs, ["rate-limited"], "{at}");
        }
        // And a limit of a request of a campaign does not get its input.
        for at in 1..=6 {
            sent(
                &scoring,
                &block,
                invalid(&format!("198.51.{at}.2")),
                78,
                false,
            );
        }
        let record = sent(&scoring, &block, plain("198.51.7.2"), 78, true).unwrap();
        assert_eq!(record.inputs, ["rate-limited"]);
    }

    #[test]
    fn the_same_test_keeps_what_was_counted_and_another_starts_again() {
        let block = block();
        let scoring = started(&block);
        for at in 1..=5 {
            sent(
                &scoring,
                &block,
                invalid(&format!("198.51.{at}.1")),
                77,
                false,
            );
        }
        // Another reason code: the scores and the signatures stay.
        let mut renamed = block.clone();
        renamed.stages[0].reason = ReasonCode::new("SCORE_HOLD").unwrap();
        scoring.retain(&policy(&renamed));
        let record = sent(&scoring, &renamed, invalid("198.51.6.1"), 77, false).unwrap();
        assert_eq!(record.inputs, ["strict-http", "campaign"]);
        // Another test: the scores stay and the signatures start again.
        let mut stricter = renamed.clone();
        stricter.campaign.as_mut().unwrap().clients = 4;
        scoring.retain(&policy(&stricter));
        let record = sent(&scoring, &stricter, invalid("198.51.1.1"), 77, false).unwrap();
        assert_eq!(
            (record.score, record.inputs),
            (Some(20), vec!["strict-http"])
        );
        // Without the node there is no table and no request is of one.
        let mut without = stricter.clone();
        without.campaign = None;
        without.inputs.pop();
        scoring.retain(&policy(&without));
        for at in 1..=8 {
            let record = sent(
                &scoring,
                &without,
                invalid(&format!("198.51.{at}.3")),
                77,
                false,
            );
            assert_eq!(record.unwrap().inputs, ["strict-http"]);
        }
    }

    #[test]
    fn a_proxy_of_a_fleet_tests_for_its_part() {
        let mut block = block();
        block.global = true;
        // The key of a fleet, so that the bits of the addresses are the
        // same in every run.
        let scoring = Scoring::shared(1_024, &Metrics::new().unwrap(), [7; 16])
            .unwrap()
            .with_replicas(3);
        scoring.retain(&policy(&block));
        // A third of six requests from a third of three addresses, and two
        // addresses at the least: one address alone is no campaign, and
        // the third address is of one at its first refusal.
        for _ in 0..4 {
            let record = sent(&scoring, &block, invalid("198.51.1.1"), 77, false).unwrap();
            assert_eq!(record.inputs, ["strict-http"]);
        }
        sent(&scoring, &block, invalid("198.51.2.1"), 77, false);
        let record = sent(&scoring, &block, invalid("198.51.3.1"), 77, false).unwrap();
        assert_eq!(record.inputs, ["strict-http", "campaign"]);
        // With the scope local each proxy keeps the test of the policy.
        block.global = false;
        scoring.retain(&policy(&block));
        let record = sent(&scoring, &block, invalid("198.51.4.1"), 77, false).unwrap();
        assert_eq!(record.inputs, ["strict-http"]);
    }
}

#[cfg(test)]
mod ladder_tests {
    use super::*;
    use crate::ListenerMode;
    use serde_json::json;

    /// Three steps: slow at 100, an answer of the operator at 300 and a
    /// refusal at 500. A refusal of a rule adds 100.
    fn policy(mode: &str) -> CompiledPolicy {
        serde_json::from_value(json!({
            "schema_version": 1, "trust": [], "routes": [], "rules": [], "exceptions": [],
            "scoring": {
                "mode": mode,
                "half_life_ticks": 6000,
                "inputs": [{"id": "rule-block", "weight": 100}],
                "stages": [
                    {"enter": 100, "leave": 40,
                     "action": {"type": "slow", "delay_ms": 100, "jitter_ms": 0, "hold_ticks": 600},
                     "reason": "SCORE_SLOW"},
                    {"enter": 300, "leave": 100,
                     "action": {"type": "respond", "status": 200, "body": "{\"items\":[]}",
                                "content_type": "application/json", "hold_ticks": 600},
                     "reason": "SCORE_ANSWER"},
                    {"enter": 500, "leave": 200,
                     "action": {"type": "block", "status": 429, "hold_ticks": 600},
                     "reason": "SCORE_BLOCK"}
                ]
            }
        }))
        .unwrap()
    }

    fn started(policy: &CompiledPolicy) -> Scoring {
        let scoring = Scoring::new(4096, &Metrics::new().unwrap()).unwrap();
        scoring.retain(policy);
        scoring
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn clean(client: IpAddr) -> AuditRecord {
        let mut record = AuditRecord::start(ListenerMode::Gateway, client, "p".into());
        record.decision = "allow";
        record
    }

    /// Makes of the record a request that a rule refused, and counts it.
    fn refuse_and_count(s: &Scoring, block: &Block, record: &mut AuditRecord, now: Tick) {
        record.decision = "block";
        record.matched = vec!["rule".into()];
        s.observe(block, &[], record, false, now);
    }

    fn feed(s: &Scoring, block: &Block, client: IpAddr, count: usize, now: Tick) {
        for _ in 0..count {
            refuse_and_count(s, block, &mut clean(client), now);
        }
    }

    fn slowed(s: &Scoring, event: &str) -> u64 {
        s.counters.slowed.with_label_values(&[event]).get()
    }

    /// Runs the wait of a request as the request path does.
    fn wait(s: &Scoring, record: &mut AuditRecord, waited: &mut Option<u32>) -> Option<Decision> {
        let client = record.client;
        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap()
            .block_on(s.slow(client, None, waited, None, record))
    }

    fn alone() -> std::sync::MutexGuard<'static, ()> {
        crate::slow::ALONE
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }

    #[test]
    fn a_stage_that_slows_holds_the_request_and_lets_it_go_on_and_be_scored() {
        let _alone = alone();
        let p = policy("enforce");
        let (s, block) = (started(&p), p.scoring.as_ref().unwrap());
        let client = ip("203.0.113.9");
        feed(&s, block, client, 1, 0);
        // The gate stops nothing and leaves what the stage asks.
        let mut record = clean(client);
        assert!(s.gate(client, block, 1, None, &mut record).is_none());
        let asked = record.scoring.as_ref().unwrap();
        assert_eq!(
            (asked.stage, asked.action, asked.enforced),
            (1, Some("slow"), false)
        );
        let slow = Slowing {
            delay_ms: 100,
            jitter_ms: 0,
        };
        assert_eq!(asked.slow, Some(slow));
        // The request waits, and then goes on.
        let (start, mut waited) = (std::time::Instant::now(), None);
        assert!(wait(&s, &mut record, &mut waited).is_none());
        assert!(start.elapsed() >= std::time::Duration::from_millis(100));
        assert_eq!(waited, Some(100));
        assert_eq!(record.scoring.as_ref().unwrap().slowed_ms, Some(100));
        assert_eq!((slowed(&s, "waited"), crate::slow::waiting()), (1, 0));
        // It is not held a second time, as when the stage of its subject
        // slows too.
        record.scoring.as_mut().unwrap().slow = Some(slow);
        let again = std::time::Instant::now();
        assert!(wait(&s, &mut record, &mut waited).is_none());
        assert!(again.elapsed() < std::time::Duration::from_millis(90));
        assert_eq!(slowed(&s, "waited"), 1);
        // It is scored as any other, and the record says how long it was
        // held.
        refuse_and_count(&s, block, &mut record, 1);
        let scored = record.scoring.unwrap();
        assert_eq!(
            (
                scored.stage,
                scored.score,
                scored.enforced,
                scored.slowed_ms
            ),
            (1, Some(200), false, Some(100))
        );
        assert_eq!(scored.action, Some("slow"));
        // So a client that goes on reaches the step above, which answers.
        feed(&s, block, client, 1, 2);
        let mut record = clean(client);
        let decision = s.gate(client, block, 3, None, &mut record).unwrap();
        let answer = Action::Respond {
            status: 200,
            body: "{\"items\":[]}".into(),
            content_type: Some("application/json".into()),
        };
        assert_eq!(decision.action, answer);
        assert_eq!(decision.reasons[0].as_str(), "SCORE_ANSWER");
        let held = record.scoring.unwrap();
        assert_eq!(
            (held.stage, held.action, held.enforced),
            (2, Some("respond"), true)
        );
        assert!(held.slow.is_none());
    }

    #[test]
    fn a_request_that_a_stage_slows_is_written_without_what_the_stage_asked() {
        let p = policy("enforce");
        let (s, block) = (started(&p), p.scoring.as_ref().unwrap());
        let client = ip("203.0.113.10");
        feed(&s, block, client, 1, 0);
        let mut record = clean(client);
        assert!(s.gate(client, block, 1, None, &mut record).is_none());
        assert_eq!(
            serde_json::to_string(&record.scoring).unwrap(),
            r#"{"mode":"enforce","stage":1,"action":"slow","reason":"SCORE_SLOW"}"#
        );
    }

    #[test]
    fn a_client_with_no_place_to_wait_in_is_refused_and_not_let_through_fast() {
        let _alone = alone();
        let p = policy("enforce");
        let (s, block) = (started(&p), p.scoring.as_ref().unwrap());
        let client = ip("203.0.113.11");
        feed(&s, block, client, 1, 0);
        let places: Vec<_> = (0..crate::slow::MAX_OF_A_CLIENT)
            .map(|_| crate::slow::Place::take(client).unwrap())
            .collect();
        let mut record = clean(client);
        assert!(s.gate(client, block, 1, None, &mut record).is_none());
        let start = std::time::Instant::now();
        let decision = wait(&s, &mut record, &mut None).expect("refused");
        assert!(start.elapsed() < std::time::Duration::from_millis(90));
        assert_eq!(decision.action, Action::Block { status: 429 });
        assert_eq!(decision.reasons[0].as_str(), "SCORE_SLOW");
        assert_eq!((slowed(&s, "client-full"), slowed(&s, "waited")), (1, 0));
        // The refusal is not counted, so it does not keep the client in the
        // stage or lift it.
        assert!(record.scoring.as_ref().unwrap().enforced);
        refuse_and_count(&s, block, &mut record, 1);
        let refused = record.scoring.unwrap();
        assert!(refused.enforced && refused.score.is_none());
        let mut next = clean(client);
        refuse_and_count(&s, block, &mut next, 2);
        assert_eq!(next.scoring.unwrap().score, Some(200));
        // Another client waits in a place of its own.
        drop(places);
        assert_eq!(crate::slow::waiting(), 0);
    }

    #[test]
    fn the_steps_end_with_their_hold_and_shadow_holds_nobody() {
        let p = policy("enforce");
        let (s, block) = (started(&p), p.scoring.as_ref().unwrap());
        let client = ip("203.0.113.12");
        feed(&s, block, client, 1, 0);
        let asked = |now: Tick| {
            let mut record = clean(client);
            let decision = s.gate(client, block, now, None, &mut record);
            assert!(decision.is_none());
            record.scoring.and_then(|record| record.slow)
        };
        assert!(asked(599).is_some());
        assert!(asked(600).is_none());
        // The same client under a policy that only records.
        let shadow = policy("shadow");
        let (s, block) = (started(&shadow), shadow.scoring.as_ref().unwrap());
        feed(&s, block, client, 5, 0);
        let mut record = clean(client);
        assert!(s.gate(client, block, 1, None, &mut record).is_none());
        assert!(record.scoring.is_none());
        assert!(wait(&s, &mut record, &mut None).is_none());
    }

    /// The ladder with the input `persistence` at 50, and with a score for
    /// the subject when asked.
    fn persisting(subject: bool) -> CompiledPolicy {
        let mut policy = serde_json::to_value(policy("enforce")).unwrap();
        let block = &mut policy["scoring"];
        let inputs = block["inputs"].as_array_mut().unwrap();
        inputs.push(json!({"id": "persistence", "weight": 50}));
        if subject {
            block["subject"] = json!({"spares": false});
        }
        serde_json::from_value(policy).unwrap()
    }

    /// One request of the client that the stage holds, as the request path
    /// sends it: asked at the gate and counted after its answer. The action
    /// of the stage and the record.
    fn held(s: &Scoring, block: &Block, client: IpAddr, now: Tick) -> (Action, ScoringRecord) {
        let mut record = clean(client);
        let decision = s.gate(client, block, now, None, &mut record).unwrap();
        record.decision = "respond";
        s.observe(block, &[], &mut record, false, now);
        (decision.action, record.scoring.unwrap())
    }

    #[test]
    fn a_client_that_goes_on_while_it_is_held_climbs_only_when_the_policy_counts_it() {
        let block_429 = Action::Block { status: 429 };
        // Without the input a request that a stage answers adds nothing.
        let p = policy("enforce");
        let (s, block) = (started(&p), p.scoring.as_ref().unwrap());
        let client = ip("203.0.113.20");
        feed(&s, block, client, 3, 0);
        for now in 1..=40 {
            let (action, record) = held(&s, block, client, now);
            assert!(matches!(action, Action::Respond { .. }), "{now}");
            assert!(record.enforced && record.inputs.is_empty() && record.score.is_none());
        }
        // With it each of them adds 50: from 300, the fourth reaches the
        // step at 500, which refuses.
        let p = persisting(false);
        let (s, block) = (started(&p), p.scoring.as_ref().unwrap());
        feed(&s, block, client, 3, 0);
        for now in 1..=4 {
            let (action, record) = held(&s, block, client, now);
            assert!(matches!(action, Action::Respond { .. }), "{now}");
            assert_eq!(record.inputs, ["persistence"]);
            assert!(record.enforced && record.score.is_none());
            assert_eq!((record.stage, record.action), (2, Some("respond")));
        }
        let (action, record) = held(&s, block, client, 5);
        assert_eq!(action, block_429);
        assert_eq!((record.stage, record.action), (3, Some("block")));
        // The top step is not made longer by a client that goes on: it was
        // entered at tick 4 and ends 600 ticks later, whatever was sent.
        for now in [6, 300, 603] {
            assert_eq!(held(&s, block, client, now).0, block_429, "{now}");
        }
        let mut after = clean(client);
        assert!(s.gate(client, block, 604, None, &mut after).is_none());
        // And the client is then one step down, with the score cut to
        // where that step is left.
        s.observe(block, &[], &mut after, false, 604);
        let after = after.scoring.unwrap();
        assert_eq!((after.stage, after.action), (2, Some("respond")));
        assert!(after.score.unwrap() <= 200, "{:?}", after.score);
        // Another client was never touched by any of it.
        let mut other = clean(ip("203.0.113.21"));
        assert!(s.gate(other.client, block, 5, None, &mut other).is_none());
        assert!(other.scoring.is_none());
    }

    #[test]
    fn a_request_refused_for_want_of_a_place_to_wait_in_counts_as_one_that_goes_on() {
        let _alone = alone();
        let p = persisting(false);
        let (s, block) = (started(&p), p.scoring.as_ref().unwrap());
        let client = ip("203.0.113.22");
        feed(&s, block, client, 1, 0);
        let places: Vec<_> = (0..crate::slow::MAX_OF_A_CLIENT)
            .map(|_| crate::slow::Place::take(client).unwrap())
            .collect();
        // From 100, four refusals of 50 reach the step at 300.
        for now in 1..=4 {
            let mut record = clean(client);
            assert!(s.gate(client, block, now, None, &mut record).is_none());
            assert!(wait(&s, &mut record, &mut None).is_some(), "{now}");
            record.decision = "block";
            s.observe(block, &[], &mut record, false, now);
            assert_eq!(record.scoring.unwrap().inputs, ["persistence"]);
        }
        drop(places);
        let (action, _) = held(&s, block, client, 5);
        assert!(matches!(action, Action::Respond { .. }));
    }

    #[test]
    fn what_a_subject_goes_on_doing_is_counted_for_the_subject_and_not_for_the_address() {
        let p = persisting(true);
        let (s, block) = (started(&p), p.scoring.as_ref().unwrap());
        let alice = Also {
            signature: 0,
            subject: Some(b"alice"),
            samples: &[],
            span: None,
        };
        // Alice does it from one address, which brings her and the address
        // to the step that answers.
        let home = ip("203.0.113.30");
        for _ in 0..3 {
            let mut record = clean(home);
            record.decision = "block";
            record.matched = vec!["rule".into()];
            s.observe_as(block, &[], &mut record, false, alice, 0);
        }
        // She goes on from an address that nothing holds: four requests
        // that the stage of her subject answers.
        let away = ip("198.51.100.40");
        let ask = |now: Tick| {
            let mut record = clean(away);
            let decision = s
                .gate_subject(away, b"alice", block, now, None, &mut record)
                .unwrap();
            record.decision = "respond";
            s.observe_as(block, &[], &mut record, false, alice, now);
            let record = record.scoring.unwrap();
            assert_eq!(record.by, Some("subject"));
            (decision.action, record)
        };
        for now in 1..=4 {
            let (action, record) = ask(now);
            assert!(matches!(action, Action::Respond { .. }), "{now}");
            assert_eq!(record.inputs, ["persistence"]);
        }
        assert_eq!(ask(5).0, Action::Block { status: 429 });
        // The address that she came from has no score for it.
        let mut record = clean(away);
        assert!(s.gate(away, block, 6, None, &mut record).is_none());
        s.observe(block, &[], &mut record, false, 6);
        assert!(record.scoring.is_none_or(|r| r.score.unwrap_or(0) == 0));
        // A request whose subject is not known is not counted for anybody.
        let mut record = clean(away);
        assert!(
            s.gate_subject(away, b"alice", block, 7, None, &mut record)
                .is_some()
        );
        s.observe(block, &[], &mut record, false, 7);
        assert!(record.scoring.unwrap().inputs.is_empty());
    }
}

#[cfg(test)]
mod rhythm_tests {
    use super::*;
    use arkgate_engine::{
        decision::ReasonCode,
        scoring::{ScoringInput, ScoringRhythm, ScoringStage},
    };

    /// `strict-http` at 10, a limit at 10 and a rhythm at 45, with one
    /// stage that blocks from 100: a client needs ten refusals alone, and
    /// two when it thinks between its requests. A rhythm is twelve pauses
    /// in a row of half a second to a minute.
    fn block() -> Block {
        let input = |id, weight| ScoringInput { id, weight };
        Block {
            mode: Mode::Enforce,
            half_life_ticks: 6_000,
            inputs: vec![
                input(ScoringInputId::RateLimited, 10),
                input(ScoringInputId::StrictHttp, 10),
                input(ScoringInputId::Rhythm, 45),
            ],
            stages: vec![ScoringStage {
                enter: 100,
                leave: 10,
                action: ScoringAction::Block {
                    status: 429,
                    hold_ticks: 600,
                },
                reason: ReasonCode::new("SCORE_BLOCK").unwrap(),
            }],
            subject: None,
            network: None,
            global: false,
            campaign: None,
            rhythm: Some(ScoringRhythm {
                run: 12,
                pause_ms: 500,
                idle_ms: 60_000,
                spread: 30,
            }),
        }
    }

    fn policy(block: &Block) -> CompiledPolicy {
        CompiledPolicy {
            schema_version: 1,
            scoring: Some(block.clone()),
            ..CompiledPolicy::default()
        }
    }

    fn started(block: &Block) -> Scoring {
        let scoring = Scoring::new(1_024, &Metrics::new().unwrap()).unwrap();
        scoring.retain(&policy(block));
        scoring
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn plain(client: &str) -> AuditRecord {
        let mut event = AuditRecord::start(crate::ListenerMode::Waf, ip(client), "p".into());
        event.client = ip(client);
        event
    }

    fn invalid(client: &str) -> AuditRecord {
        let mut event = plain(client);
        event.reasons = vec!["INVALID_HTTP".into()];
        event
    }

    /// One finished request that began at `start` and took 100 ms, and its
    /// record.
    fn sent(
        scoring: &Scoring,
        block: &Block,
        mut event: AuditRecord,
        start: u64,
        limited: bool,
    ) -> Option<ScoringRecord> {
        let also = Also {
            span: Some((start, start + 100)),
            ..Also::default()
        };
        let now = ((start + 100) / 100) as Tick;
        scoring.observe_as(block, &[], &mut event, limited, also, now);
        event.scoring
    }

    /// The pause before the request `n` of something that reads an answer
    /// before it goes on: two to nine seconds, never two alike in a row.
    fn thought(n: u64) -> u64 {
        2_000 + (n * 3_700) % 7_000
    }

    /// `count` requests that do nothing, one at a time with a pause to
    /// think before each. When the last answer ended.
    fn browse(scoring: &Scoring, block: &Block, client: &str, from: u64, count: u64) -> u64 {
        let mut at = from;
        for n in 0..count {
            at += thought(n);
            let record = sent(scoring, block, plain(client), at, false);
            assert!(record.is_none_or(|record| record.inputs.is_empty()), "{n}");
            at += 100;
        }
        at
    }

    #[test]
    fn a_client_that_thinks_between_its_requests_is_told_when_it_does_something() {
        let block = block();
        let scoring = started(&block);
        // Thirteen requests that do nothing are twelve pauses: the rhythm
        // is there, and it alone adds nothing to any score.
        let at = browse(&scoring, &block, "198.51.100.7", 1_000, 13);
        // The first request with an input is told of it.
        let record = sent(&scoring, &block, invalid("198.51.100.7"), at + 3_000, false).unwrap();
        assert_eq!(record.inputs, ["strict-http", "rhythm"]);
        assert_eq!(record.score, Some(55));
        let seen = record.rhythm.unwrap();
        assert_eq!((seen.run, seen.pause_ms), (13, 3_000));
        assert!(seen.varied >= 11, "{seen:?}");
        // The second brings it to the stage, where ten would without.
        let record = sent(&scoring, &block, invalid("198.51.100.7"), at + 7_600, false).unwrap();
        assert_eq!((record.stage, record.action), (1, Some("block")));
        // The record of a request without the input has no field.
        let text = serde_json::to_string(&sent(&scoring, &block, plain("203.0.113.9"), 5, false));
        assert!(!text.unwrap().contains("rhythm"));
    }

    #[test]
    fn the_rhythm_of_a_request_is_written_as_three_numbers() {
        let block = block();
        let scoring = started(&block);
        let at = browse(&scoring, &block, "198.51.100.7", 1_000, 13);
        let record = sent(&scoring, &block, invalid("198.51.100.7"), at + 3_000, false);
        let text = serde_json::to_string(&record).unwrap();
        assert!(
            text.contains(r#""rhythm":{"run":13,"varied":12,"pause_ms":3000}"#),
            "{text}"
        );
    }

    #[test]
    fn a_loop_and_a_browser_and_a_timer_do_not_get_the_input() {
        let block = block();
        let scoring = started(&block);
        // A script that asks again the moment that it has an answer.
        let mut at = 1_000;
        for n in 0..9 {
            let record = sent(&scoring, &block, invalid("198.51.100.1"), at, false).unwrap();
            assert_eq!(record.inputs, ["strict-http"], "{n}");
            at += 100 + 5 + n;
        }
        // A browser: six requests at once for every page, and a pause to
        // read. The last of each page is refused.
        let mut at = 1_000;
        for page in 0..30 {
            for more in 0..5 {
                sent(
                    &scoring,
                    &block,
                    plain("198.51.100.2"),
                    at + 20 * more,
                    false,
                );
            }
            let record = sent(&scoring, &block, invalid("198.51.100.2"), at + 90, false);
            // It is held from its tenth refusal, as without the node.
            let inputs = record.map(|record| record.inputs).unwrap_or_default();
            assert!(!inputs.contains(&"rhythm"), "{page}");
            at += 4_000 + thought(page);
        }
        // A probe that asks every five seconds, almost to the millisecond.
        let mut at = 1_000;
        for n in 0..40 {
            let record = sent(&scoring, &block, plain("198.51.100.3"), at, false);
            assert!(record.is_none_or(|record| record.inputs.is_empty()));
            at += 100 + 4_990 + (n * 7) % 20;
        }
        let record = sent(&scoring, &block, invalid("198.51.100.3"), at, false).unwrap();
        assert_eq!(record.inputs, ["strict-http"]);
    }

    #[test]
    fn a_limit_alone_is_not_added_to_and_a_request_without_its_times_is_not_counted() {
        let block = block();
        let scoring = started(&block);
        let at = browse(&scoring, &block, "198.51.100.7", 1_000, 13);
        // A limit says how much a client asked for, and a client that
        // paces itself does not ask for much.
        let record = sent(&scoring, &block, plain("198.51.100.7"), at + 3_000, true).unwrap();
        assert_eq!(record.inputs, ["rate-limited"]);
        // A caller that knows no times: the score is counted as it was.
        let mut event = invalid("198.51.100.7");
        scoring.observe_as(&block, &[], &mut event, false, Also::default(), 700);
        assert_eq!(event.scoring.unwrap().inputs, ["strict-http"]);
    }

    #[test]
    fn an_ingress_and_a_request_that_a_stage_held_take_no_place_in_the_table() {
        let block = block();
        let scoring = started(&block);
        let used = |scoring: &Scoring| {
            scoring.publish();
            scoring.counters.rhythms.get()
        };
        assert_eq!(used(&scoring), 0);
        sent(&scoring, &block, plain("198.51.100.7"), 1_000, false);
        assert_eq!(used(&scoring), 1);
        // The address of a load balancer that the policy trusts.
        let trust = [Ingress {
            id: "edge".into(),
            peer_cidrs: vec!["203.0.113.0/24".parse().unwrap()],
            mtls_required: false,
            client_ip: arkgate_engine::ir::ClientIpSource::ForwardedFor { trusted_hops: 0 },
        }];
        let mut event = plain("203.0.113.5");
        let also = Also {
            span: Some((1_000, 1_100)),
            ..Also::default()
        };
        scoring.observe_as(&block, &trust, &mut event, false, also, 11);
        assert_eq!(used(&scoring), 1);
        // A request that a stage refused.
        let mut event = plain("198.51.100.8");
        event.scoring = Some(ScoringRecord {
            enforced: true,
            spared: false,
            ..ScoringRecord::spared("enforce")
        });
        scoring.observe_as(&block, &[], &mut event, false, also, 11);
        assert_eq!(used(&scoring), 1);
    }

    #[test]
    fn the_same_test_keeps_what_was_counted_and_another_starts_again() {
        let block = block();
        let scoring = started(&block);
        let at = browse(&scoring, &block, "198.51.100.7", 1_000, 13);
        // Another reason code: the scores and the rhythms stay.
        let mut renamed = block.clone();
        renamed.stages[0].reason = ReasonCode::new("SCORE_HOLD").unwrap();
        scoring.retain(&policy(&renamed));
        let record = sent(
            &scoring,
            &renamed,
            invalid("198.51.100.7"),
            at + 3_000,
            false,
        );
        assert_eq!(record.unwrap().inputs, ["strict-http", "rhythm"]);
        // Another test: the score stays and the rhythms start again. The
        // score is the 55 of five seconds ago, a little less by now, and
        // 10 for this request.
        let mut longer = renamed.clone();
        longer.rhythm.as_mut().unwrap().run = 20;
        scoring.retain(&policy(&longer));
        let record = sent(
            &scoring,
            &longer,
            invalid("198.51.100.7"),
            at + 8_000,
            false,
        )
        .unwrap();
        assert_eq!(record.inputs, ["strict-http"]);
        assert!(record.score.is_some_and(|score| (62..=65).contains(&score)));
        // Without the node there is no table.
        let mut without = longer.clone();
        without.rhythm = None;
        without.inputs.pop();
        scoring.retain(&policy(&without));
        scoring.publish();
        assert_eq!(scoring.counters.rhythms.get(), 0);
    }

    #[test]
    fn a_proxy_of_a_fleet_asks_for_its_part_of_a_run() {
        let mut block = block();
        block.global = true;
        let scoring = Scoring::shared(1_024, &Metrics::new().unwrap(), [7; 16])
            .unwrap()
            .with_replicas(3);
        scoring.retain(&policy(&block));
        // A third of twelve pauses: five requests that this proxy saw.
        let at = browse(&scoring, &block, "198.51.100.7", 1_000, 5);
        let record = sent(&scoring, &block, invalid("198.51.100.7"), at + 3_000, false).unwrap();
        assert_eq!(record.inputs, ["strict-http", "rhythm"]);
        // With the scope local the proxy keeps the test of the policy, and
        // starts to count again.
        block.global = false;
        scoring.retain(&policy(&block));
        let at = browse(&scoring, &block, "198.51.100.9", 1_000, 5);
        let record = sent(&scoring, &block, invalid("198.51.100.9"), at + 3_000, false).unwrap();
        assert_eq!(record.inputs, ["strict-http"]);
    }
}

#[cfg(test)]
mod work_tests {
    use super::*;
    use crate::ListenerMode;
    use crate::work::{ASK, ASK_BITS, PROOF};
    use pingora::http::RequestHeader;
    use serde_json::json;
    use sha2::{Digest, Sha256};

    /// Three steps: work of 8 bits at 100, of 12 bits at 300 and a refusal
    /// at 500. A refusal of a rule adds 100, and with `persistence` a
    /// request that a stage held adds 10.
    fn policy(mode: &str, persistence: bool) -> CompiledPolicy {
        let mut inputs = vec![json!({"id": "rule-block", "weight": 100})];
        if persistence {
            inputs.push(json!({"id": "persistence", "weight": 10}));
        }
        let work = |bits: u8| json!({"type": "challenge", "bits": bits, "valid_secs": 300, "status": 429, "hold_ticks": 600});
        serde_json::from_value(json!({
            "schema_version": 1, "trust": [], "routes": [], "rules": [], "exceptions": [],
            "scoring": {
                "mode": mode,
                "half_life_ticks": 6000,
                "inputs": inputs,
                "stages": [
                    {"enter": 100, "leave": 40, "action": work(8), "reason": "SCORE_WORK"},
                    {"enter": 300, "leave": 100, "action": work(12), "reason": "SCORE_MORE_WORK"},
                    {"enter": 500, "leave": 200,
                     "action": {"type": "block", "status": 429, "hold_ticks": 600},
                     "reason": "SCORE_BLOCK"}
                ]
            }
        }))
        .unwrap()
    }

    fn started(policy: &CompiledPolicy) -> Scoring {
        let scoring = Scoring::new(4096, &Metrics::new().unwrap()).unwrap();
        scoring.retain(policy);
        scoring
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn clean(client: IpAddr) -> AuditRecord {
        let mut record = AuditRecord::start(ListenerMode::Gateway, client, "p".into());
        record.decision = "allow";
        record
    }

    fn feed(s: &Scoring, block: &Block, client: IpAddr, count: usize, now: Tick) {
        for _ in 0..count {
            let mut record = clean(client);
            record.decision = "block";
            record.matched = vec!["rule".into()];
            s.observe(block, &[], &mut record, false, now);
        }
    }

    fn request(headers: &[(&'static str, &str)]) -> RequestHeader {
        let mut request = RequestHeader::build("GET", b"/orders", None).unwrap();
        for (name, value) in headers {
            request.append_header(*name, *value).unwrap();
        }
        request
    }

    fn worked(s: &Scoring, event: &str) -> u64 {
        s.counters.worked.with_label_values(&[event]).get()
    }

    /// A request of the client at the gate and at the work, as the request
    /// path asks them: what it was answered with, and its record.
    fn ask(
        s: &Scoring,
        block: &Block,
        client: IpAddr,
        request: &RequestHeader,
        now: Tick,
    ) -> (Option<(Decision, AnswerHeaders)>, AuditRecord) {
        let mut record = clean(client);
        assert!(s.gate(client, block, now, None, &mut record).is_none());
        let mut done = None;
        let asked = s.work(client, None, request, &mut done, None, &mut record);
        assert_eq!(done.is_some(), asked.is_none() && record.scoring.is_some());
        (asked, record)
    }

    fn header(headers: &AnswerHeaders, name: &str) -> String {
        let found = headers.iter().find(|(known, _)| *known == name);
        found.map(|(_, value)| value.clone()).unwrap_or_default()
    }

    #[test]
    fn a_stage_that_asks_for_work_answers_with_the_token_and_lets_the_proof_through() {
        let p = policy("enforce", false);
        let (s, block) = (started(&p), p.scoring.as_ref().unwrap());
        let client = ip("203.0.113.9");
        feed(&s, block, client, 1, 0);
        // The gate stops nothing and leaves what the stage asks.
        let mut record = clean(client);
        assert!(s.gate(client, block, 1, None, &mut record).is_none());
        let left = record.scoring.as_ref().unwrap();
        assert_eq!(
            (left.stage, left.action, left.enforced),
            (1, Some("challenge"), false)
        );
        let asks = Working {
            bits: 8,
            valid_secs: 300,
            status: 429,
        };
        assert_eq!(left.work, Some(asks));
        // A request without a proof is answered with the token.
        let plain = request(&[("accept", "application/json")]);
        let (asked, record) = ask(&s, block, client, &plain, 1);
        let (decision, headers) = asked.unwrap();
        let token = header(&headers, ASK);
        assert_eq!(header(&headers, ASK_BITS), "8");
        assert_eq!(
            decision.action,
            Action::Respond {
                status: 429,
                body: format!("{{\"work\":\"sha-256\",\"bits\":8,\"token\":\"{token}\"}}"),
                content_type: None,
            }
        );
        assert_eq!(decision.reasons[0].as_str(), "SCORE_WORK");
        let held = record.scoring.unwrap();
        assert_eq!(
            (held.enforced, held.worked, held.work),
            (true, Some("asked"), None)
        );
        assert_eq!(worked(&s, "asked"), 1);
        // A browser that asks for a page gets one that does the work.
        let browser = request(&[("accept", "text/html,*/*;q=0.8")]);
        let (asked, _) = ask(&s, block, client, &browser, 1);
        let (decision, headers) = asked.unwrap();
        let Action::Respond { body, .. } = decision.action else {
            panic!("no answer");
        };
        assert!(body.starts_with("<!doctype html>") && body.contains(&token));
        assert!(header(&headers, "content-security-policy").starts_with("default-src 'none'"));
        // With the proof the request goes on, by its header or its cookie.
        let proof = crate::work::solve(&token, 8);
        let (asked, mut record) = ask(&s, block, client, &request(&[(PROOF, &proof)]), 1);
        assert!(asked.is_none());
        let passed = record.scoring.as_ref().unwrap();
        assert_eq!((passed.enforced, passed.worked), (false, Some("passed")));
        let cookie = format!("theme=dark; ag_work={proof}");
        let (asked, _) = ask(&s, block, client, &request(&[("cookie", &cookie)]), 1);
        assert!(asked.is_none());
        assert_eq!(worked(&s, "passed"), 2);
        // It is scored as any other, and the record says that it had the
        // work.
        record.decision = "block";
        record.matched = vec!["rule".into()];
        s.observe(block, &[], &mut record, false, 1);
        let scored = record.scoring.unwrap();
        assert_eq!(
            (scored.score, scored.enforced, scored.worked),
            (Some(200), false, Some("passed"))
        );
        let text = serde_json::to_string(&scored).unwrap();
        assert!(
            text.contains(r#""worked":"passed""#) && !text.contains(r#""work""#),
            "{text}"
        );
    }

    #[test]
    fn one_proof_serves_the_address_and_the_subject_when_it_has_the_bits_of_both() {
        use crate::work::{Holder, Verdict};
        let p = policy("enforce", false);
        let (s, block) = (started(&p), p.scoring.as_ref().unwrap());
        let client = ip("203.0.113.9");
        feed(&s, block, client, 1, 0);
        let (asked, _) = ask(&s, block, client, &request(&[]), 1);
        let proof = crate::work::solve(&header(&asked.unwrap().1, ASK), 8);
        let with = request(&[(PROOF, &proof)]);
        let (asked, mut record) = ask(&s, block, client, &with, 1);
        assert!(asked.is_none());
        // The stage of its subject asks the same request, as the request
        // path does after the token of the request was verified. It reads
        // the proof of the address.
        let of_subject = |record: &mut AuditRecord, bits| {
            let scoring = record.scoring.as_mut().unwrap();
            scoring.by = Some("subject");
            scoring.work = Some(Working {
                bits,
                valid_secs: 60,
                status: 403,
            });
        };
        let subject = Some(b"alice".as_slice());
        let mut done = Some(300);
        of_subject(&mut record, 8);
        let asked = s.work(client, subject, &with, &mut done, None, &mut record);
        assert!(asked.is_none());
        assert_eq!(record.scoring.as_ref().unwrap().worked, Some("passed"));
        // A stage that asks for more than the proof has tells the client
        // to go on with the token of its address, for as long as the stage
        // of the address lets one be good.
        of_subject(&mut record, 26);
        let (decision, headers) = s
            .work(client, subject, &with, &mut done, None, &mut record)
            .unwrap();
        assert!(matches!(
            decision.action,
            Action::Respond { status: 403, .. }
        ));
        assert_eq!(header(&headers, ASK_BITS), "26");
        let held = record.scoring.as_ref().unwrap();
        assert_eq!((held.worked, held.enforced), (Some("weak"), true));
        let again = crate::work::solve(&header(&headers, ASK), 8);
        let now = crate::snapshot::now();
        let home = Holder::Address(client);
        assert_eq!(
            crate::work::check(&again, home, now, 300, 8),
            Verdict::Passed
        );
        let other = Holder::Subject(b"alice");
        assert_eq!(
            crate::work::check(&again, other, now, 300, 8),
            Verdict::Invalid
        );
        // A subject whose address no stage asks works on a token of its
        // own, from whatever address it comes.
        let mut done = None;
        of_subject(&mut record, 8);
        let (_, headers) = s
            .work(client, subject, &request(&[]), &mut done, None, &mut record)
            .unwrap();
        let own = crate::work::solve(&header(&headers, ASK), 8);
        assert_eq!(crate::work::check(&own, other, now, 60, 8), Verdict::Passed);
        let elsewhere = ip("198.51.100.77");
        of_subject(&mut record, 8);
        let far = s.work(
            elsewhere,
            subject,
            &request(&[(PROOF, &own)]),
            &mut done,
            None,
            &mut record,
        );
        assert!(far.is_none() && done == Some(60));
    }

    #[test]
    fn the_work_of_one_client_is_nothing_to_another_and_what_is_no_proof_is_asked_again() {
        let p = policy("enforce", false);
        let (s, block) = (started(&p), p.scoring.as_ref().unwrap());
        let (client, other) = (ip("203.0.113.9"), ip("203.0.113.10"));
        feed(&s, block, client, 1, 0);
        feed(&s, block, other, 1, 0);
        let (asked, _) = ask(&s, block, client, &request(&[]), 1);
        let token = header(&asked.unwrap().1, ASK);
        let proof = crate::work::solve(&token, 8);
        let (asked, record) = ask(&s, block, other, &request(&[(PROOF, &proof)]), 1);
        let (_, headers) = asked.unwrap();
        assert_ne!(header(&headers, ASK), token);
        assert_eq!(record.scoring.unwrap().worked, Some("invalid"));
        let (asked, record) = ask(&s, block, client, &request(&[(PROOF, "1.0.0.0")]), 1);
        assert!(asked.is_some());
        assert_eq!(record.scoring.unwrap().worked, Some("invalid"));
        assert_eq!((worked(&s, "invalid"), worked(&s, "passed")), (2, 0));
        // A client that no stage holds is asked nothing, with or without a
        // proof.
        let free = ip("203.0.113.11");
        let mut record = clean(free);
        assert!(s.gate(free, block, 1, None, &mut record).is_none());
        let mut done = None;
        assert!(
            s.work(free, None, &request(&[]), &mut done, None, &mut record)
                .is_none()
        );
        assert!(done.is_none() && record.scoring.is_none());
    }

    #[test]
    fn a_client_that_climbs_has_to_work_again_and_one_that_goes_on_without_is_refused() {
        let p = policy("enforce", false);
        let (s, block) = (started(&p), p.scoring.as_ref().unwrap());
        let client = ip("203.0.113.9");
        feed(&s, block, client, 1, 0);
        let (asked, _) = ask(&s, block, client, &request(&[]), 1);
        let token = header(&asked.unwrap().1, ASK);
        // Work of eight bits and not of twelve.
        let weak = (0u64..)
            .map(|count| format!("{token}.{count}"))
            .find(|proof| (8..12).contains(&crate::work::zeros(&Sha256::digest(proof.as_bytes()))))
            .unwrap();
        let with = request(&[(PROOF, &weak)]);
        assert!(ask(&s, block, client, &with, 1).0.is_none());
        // Two more refusals: the stage that asks for twelve.
        feed(&s, block, client, 2, 1);
        let (asked, record) = ask(&s, block, client, &with, 2);
        let (decision, headers) = asked.unwrap();
        assert_eq!(header(&headers, ASK_BITS), "12");
        assert_eq!(decision.reasons[0].as_str(), "SCORE_MORE_WORK");
        let held = record.scoring.unwrap();
        assert_eq!((held.stage, held.worked), (2, Some("weak")));
        let strong = crate::work::solve(&header(&headers, ASK), 12);
        assert!(
            ask(&s, block, client, &request(&[(PROOF, &strong)]), 2)
                .0
                .is_none()
        );
        // Two more: the stage that refuses, with any proof.
        feed(&s, block, client, 2, 2);
        let mut record = clean(client);
        let refused = s.gate(client, block, 3, None, &mut record).unwrap();
        assert_eq!(refused.action, Action::Block { status: 429 });
    }

    #[test]
    fn a_request_that_was_asked_counts_as_one_that_goes_on_and_shadow_asks_nobody() {
        let p = policy("enforce", true);
        let (s, block) = (started(&p), p.scoring.as_ref().unwrap());
        let client = ip("203.0.113.9");
        feed(&s, block, client, 1, 0);
        // Asked, and counted with the input of a held request.
        let (asked, mut record) = ask(&s, block, client, &request(&[]), 1);
        let token = header(&asked.unwrap().1, ASK);
        s.observe(block, &[], &mut record, false, 1);
        assert_eq!(record.scoring.unwrap().inputs, ["persistence"]);
        // One with the proof is a request as any other, and adds nothing.
        let proof = crate::work::solve(&token, 8);
        let (asked, mut record) = ask(&s, block, client, &request(&[(PROOF, &proof)]), 1);
        assert!(asked.is_none());
        s.observe(block, &[], &mut record, false, 1);
        let scored = record.scoring.unwrap();
        assert_eq!((scored.inputs.len(), scored.worked), (0, Some("passed")));

        // In shadow a stage only records.
        let p = policy("shadow", false);
        let (s, block) = (started(&p), p.scoring.as_ref().unwrap());
        feed(&s, block, client, 1, 0);
        let (asked, record) = ask(&s, block, client, &request(&[]), 1);
        assert!(asked.is_none());
        assert!(record.scoring.is_none_or(|record| record.work.is_none()));
        assert_eq!(worked(&s, "asked"), 0);
    }
}
