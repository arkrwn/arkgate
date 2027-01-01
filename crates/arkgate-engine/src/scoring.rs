//! The compiled `scoring` block. Plain data, already validated.

use serde::{Deserialize, Serialize};

use crate::decision::{Mode, ReasonCode};

/// Combined scoring of a client. Left out of a compiled policy that has no
/// such block, so that policy serializes and hashes as it always did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Scoring {
    /// `Shadow` records what a stage would have done and changes no request.
    pub mode: Mode,
    /// In ticks of 100 ms, see [`Scoring::TICK_MS`].
    pub half_life_ticks: u32,
    /// The inputs that are on, at most one of each, in the order of
    /// [`ScoringInputId`].
    pub inputs: Vec<ScoringInput>,
    /// At most [`Scoring::MAX_STAGES`], each entering and leaving above the
    /// one before.
    pub stages: Vec<ScoringStage>,
    /// The subject of a verified token has a score of its own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<ScoringSubject>,
    /// The network of an address has a score of its own: the
    /// `/24` of an IPv4 address and the `/48` of an IPv6 address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<ScoringNetwork>,
    /// The replicas of the proxy share the inputs of a score,
    /// through the store of the process file. A policy without it
    /// serializes as it did before.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub global: bool,
    /// Clients of many addresses that are one program are seen as one
    /// campaign. A policy without it serializes as it did before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub campaign: Option<ScoringCampaign>,
    /// A client that sends one request at a time and thinks between them
    /// is seen. A policy without it serializes as it did before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rhythm: Option<ScoringRhythm>,
}

/// When a client has the rhythm of something that thinks between its
/// requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScoringRhythm {
    /// The fewest pauses in a row.
    pub run: u16,
    /// The least pause, in milliseconds: from the end of an answer to the
    /// start of the next request.
    pub pause_ms: u32,
    /// The longest pause. A longer one ends the sitting.
    pub idle_ms: u32,
    /// By how many percent a pause differs from the one before it to count
    /// as varied. Zero counts every pause, and with it a timer.
    pub spread: u16,
}

impl ScoringRhythm {
    pub const MIN_RUN: u32 = 5;
    pub const MAX_RUN: u32 = 500;
    pub const DEFAULT_RUN: u16 = 12;
    pub const MIN_PAUSE_MS: u32 = 100;
    /// 10 seconds.
    pub const MAX_PAUSE_MS: u32 = 10_000;
    pub const DEFAULT_PAUSE_MS: u32 = 500;
    /// 5 seconds.
    pub const MIN_IDLE_MS: u32 = 5_000;
    /// 10 minutes.
    pub const MAX_IDLE_MS: u32 = 600_000;
    /// One minute.
    pub const DEFAULT_IDLE_MS: u32 = 60_000;
    pub const MAX_SPREAD: u32 = 400;
    pub const DEFAULT_SPREAD: u16 = 30;
}

/// When the clients with one signature are a campaign. All
/// three tests hold within the window.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScoringCampaign {
    /// In ticks of 100 ms.
    pub window_ticks: u32,
    /// The fewest different addresses.
    pub clients: u16,
    /// The fewest requests of them that had an input of the score.
    pub min_samples: u32,
    /// The least part of all their requests that had one, in percent.
    pub share: u8,
}

impl ScoringCampaign {
    /// 10 seconds.
    pub const MIN_WINDOW_TICKS: u32 = 100;
    /// 24 hours.
    pub const MAX_WINDOW_TICKS: u32 = 864_000;
    /// 10 minutes.
    pub const DEFAULT_WINDOW_TICKS: u32 = 6_000;
    /// One address is a client and no campaign.
    pub const MIN_CLIENTS: u32 = 2;
    /// What a set of 128 bits can tell from a full set.
    pub const MAX_CLIENTS: u32 = 100;
    pub const DEFAULT_CLIENTS: u16 = 5;
    pub const MAX_SAMPLES: u32 = 1_000_000;
    pub const DEFAULT_SAMPLES: u32 = 20;
    pub const DEFAULT_SHARE: u8 = 50;
    /// The input that does not count for a campaign: a limit says how much
    /// a client asked for and not what, and the clients of one program
    /// reach a limit together when the application is slow.
    pub const NOT_COUNTED: ScoringInputId = ScoringInputId::RateLimited;
}

/// The score of a network.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ScoringNetwork {
    /// A stage of the network holds every address of it. Without it a stage
    /// holds only an address that does again what the network is held for.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub whole: bool,
}

/// The score of a verified subject.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ScoringSubject {
    /// A request of a subject that no stage holds is not held by the stage
    /// of its address or of its network.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub spares: bool,
}

impl Scoring {
    /// One tick of the clock of the layer in milliseconds, as in the
    /// behavior block.
    pub const TICK_MS: u64 = 100;
    /// One minute.
    pub const MIN_HALF_LIFE_TICKS: u32 = 600;
    /// 24 hours.
    pub const MAX_HALF_LIFE_TICKS: u32 = 864_000;
    /// 10 minutes.
    pub const DEFAULT_HALF_LIFE_TICKS: u32 = 6_000;
    /// 10 seconds.
    pub const MIN_HOLD_TICKS: u32 = 100;
    /// 24 hours.
    pub const MAX_HOLD_TICKS: u32 = 864_000;
    /// 10 minutes.
    pub const DEFAULT_HOLD_TICKS: u32 = 6_000;
    pub const MAX_WEIGHT: u32 = 100;
    pub const MAX_SCORE: u32 = 1_000;
    pub const MAX_STAGES: usize = 4;
    /// The status of a `block` that names none.
    pub const DEFAULT_STATUS: u16 = 429;
    /// The shortest wait of a `slow`.
    pub const MIN_DELAY_MS: u32 = 100;
    /// The longest wait of a `slow`, with its jitter: 30 seconds.
    pub const MAX_DELAY_MS: u32 = 30_000;
    /// The wait of a `slow` that names none.
    pub const DEFAULT_DELAY_MS: u32 = 2_000;
    /// The status of a `respond` that names none.
    pub const DEFAULT_ANSWER_STATUS: u16 = 200;
    /// The most bytes of the body of a `respond`.
    pub const MAX_ANSWER_BYTES: usize = 4_096;
    /// The fewest zero bits that a `challenge` asks for: 256
    /// hashes on average.
    pub const MIN_WORK_BITS: u32 = 8;
    /// The most: 67 million hashes on average. The script of the page
    /// reads the first 32 bits of a hash.
    pub const MAX_WORK_BITS: u32 = 26;
    /// 262,144 hashes on average.
    pub const DEFAULT_WORK_BITS: u8 = 18;
    /// How long a proof is good for at the least, in seconds.
    pub const MIN_WORK_VALID_SECS: u32 = 30;
    /// One hour.
    pub const MAX_WORK_VALID_SECS: u32 = 3_600;
    /// Five minutes.
    pub const DEFAULT_WORK_VALID_SECS: u32 = 300;

    /// Whether a stage of the block asks a client for work.
    pub fn asks_work(&self) -> bool {
        let asks = |stage: &ScoringStage| matches!(stage.action, ScoringAction::Challenge { .. });
        self.stages.iter().any(asks)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ScoringInputId {
    RuleBlock,
    CrsBlock,
    RateLimited,
    FlowRefused,
    Honeypot,
    StrictHttp,
    AuthFailureBurst,
    CredentialStuffing,
    Enumeration,
    SequentialId,
    ObjectProbing,
    ObjectSpread,
    // The kinds of a refusal of a sequence flow. New inputs are
    // added at the end: the place of an input is its bit in a table.
    FlowForged,
    FlowSkipped,
    FlowReplayed,
    FlowRushed,
    FlowTampered,
    FlowOutside,
    IdentityChange,
    UnusualOrder,
    Trap,
    Canary,
    Lure,
    RouteSweep,
    InputProbing,
    AccessProbing,
    ParameterProbing,
    Campaign,
    Persistence,
    Rhythm,
    FalseAgent,
    ObjectForeign,
    ObjectUngiven,
    ShapeListed,
    ShapeChanged,
    FalseBrowser,
    PromptInjected,
    PromptVaried,
    PromptOver,
    PromptLeaked,
}

impl ScoringInputId {
    pub const ALL: [Self; 40] = [
        Self::RuleBlock,
        Self::CrsBlock,
        Self::RateLimited,
        Self::FlowRefused,
        Self::Honeypot,
        Self::StrictHttp,
        Self::AuthFailureBurst,
        Self::CredentialStuffing,
        Self::Enumeration,
        Self::SequentialId,
        Self::ObjectProbing,
        Self::ObjectSpread,
        Self::FlowForged,
        Self::FlowSkipped,
        Self::FlowReplayed,
        Self::FlowRushed,
        Self::FlowTampered,
        Self::FlowOutside,
        Self::IdentityChange,
        Self::UnusualOrder,
        Self::Trap,
        Self::Canary,
        Self::Lure,
        Self::RouteSweep,
        Self::InputProbing,
        Self::AccessProbing,
        Self::ParameterProbing,
        Self::Campaign,
        Self::Persistence,
        Self::Rhythm,
        Self::FalseAgent,
        Self::ObjectForeign,
        Self::ObjectUngiven,
        Self::ShapeListed,
        Self::ShapeChanged,
        Self::FalseBrowser,
        Self::PromptInjected,
        Self::PromptVaried,
        Self::PromptOver,
        Self::PromptLeaked,
    ];

    /// The inputs that say something more of a request that another input
    /// fired at, or of one that a stage held. None of them brings a client
    /// to a stage alone, so a block needs an input beside them.
    pub const fn on_top(self) -> bool {
        matches!(
            self,
            Self::Campaign | Self::Persistence | Self::Rhythm | Self::FalseBrowser
        )
    }

    /// The inputs that are a signal of the behavior block.
    pub const fn behavior_signal(self) -> bool {
        matches!(
            self,
            Self::AuthFailureBurst
                | Self::CredentialStuffing
                | Self::Enumeration
                | Self::SequentialId
                | Self::ObjectProbing
                | Self::ObjectSpread
                | Self::IdentityChange
                | Self::UnusualOrder
                | Self::RouteSweep
                | Self::InputProbing
                | Self::AccessProbing
                | Self::ParameterProbing
        )
    }

    /// The input with this name.
    pub fn named(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|id| id.name() == name)
    }

    /// The name that the policy, the audit record and the metrics use.
    pub const fn name(self) -> &'static str {
        match self {
            Self::RuleBlock => "rule-block",
            Self::CrsBlock => "crs-block",
            Self::RateLimited => "rate-limited",
            Self::FlowRefused => "flow-refused",
            Self::Honeypot => "honeypot",
            Self::StrictHttp => "strict-http",
            Self::AuthFailureBurst => "auth-failure-burst",
            Self::CredentialStuffing => "credential-stuffing",
            Self::Enumeration => "enumeration",
            Self::SequentialId => "sequential-id",
            Self::ObjectProbing => "object-probing",
            Self::ObjectSpread => "object-spread",
            Self::FlowForged => "flow-forged",
            Self::FlowSkipped => "flow-skipped",
            Self::FlowReplayed => "flow-replayed",
            Self::FlowRushed => "flow-rushed",
            Self::FlowTampered => "flow-tampered",
            Self::FlowOutside => "flow-outside",
            Self::IdentityChange => "identity-change",
            Self::UnusualOrder => "unusual-order",
            Self::Trap => "trap",
            Self::Canary => "canary",
            Self::Lure => "lure",
            Self::RouteSweep => "route-sweep",
            Self::InputProbing => "input-probing",
            Self::AccessProbing => "access-probing",
            Self::ParameterProbing => "parameter-probing",
            Self::Campaign => "campaign",
            Self::Persistence => "persistence",
            Self::Rhythm => "rhythm",
            Self::FalseAgent => "false-agent",
            Self::ObjectForeign => "object-foreign",
            Self::ObjectUngiven => "object-ungiven",
            Self::ShapeListed => "shape-listed",
            Self::ShapeChanged => "shape-changed",
            Self::FalseBrowser => "false-browser",
            Self::PromptInjected => "prompt-injected",
            Self::PromptVaried => "prompt-varied",
            Self::PromptOver => "prompt-over",
            Self::PromptLeaked => "prompt-leaked",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScoringInput {
    pub id: ScoringInputId,
    /// 1 to [`Scoring::MAX_WEIGHT`].
    pub weight: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScoringStage {
    /// 1 to [`Scoring::MAX_SCORE`].
    pub enter: u16,
    /// At most half of `enter`.
    pub leave: u16,
    pub action: ScoringAction,
    pub reason: ReasonCode,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", tag = "type")]
pub enum ScoringAction {
    /// Record only.
    Detect,
    /// A local answer with `status` for at most `hold_ticks`.
    Block { status: u16, hold_ticks: u32 },
    /// The request goes to the honeypot `upstream` for at most `hold_ticks`.
    Divert { upstream: String, hold_ticks: u32 },
    /// The request waits `delay_ms` and up to `jitter_ms` more, and then
    /// goes on as if nothing held it. It is still evaluated and
    /// scored, so a client that goes on reaches the stage above.
    Slow {
        delay_ms: u32,
        jitter_ms: u32,
        hold_ticks: u32,
    },
    /// A local answer that the operator wrote, for every request of the
    /// client: a status, which may be a success, a body and its
    /// media type.
    Respond {
        status: u16,
        body: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        content_type: Option<String>,
        hold_ticks: u32,
    },
    /// The client is asked for work before its requests go on: a
    /// value whose hash together with a token of the proxy begins with
    /// `bits` zero bits. A request with such a proof goes on as if nothing
    /// held it, and is evaluated and scored. One without gets `status` and
    /// the token. A proof is good for `valid_secs`.
    Challenge {
        bits: u8,
        valid_secs: u32,
        status: u16,
        hold_ticks: u32,
    },
}

impl ScoringAction {
    /// Whether the action changes what happens to a request when the mode
    /// is `Enforce`.
    pub const fn enforces(&self) -> bool {
        !matches!(self, Self::Detect)
    }

    /// Whether a request of a client in the stage still reaches the
    /// evaluation and is scored: everything but a stage that answers or
    /// diverts. A request of a stage that asks for work does when it has
    /// the proof.
    pub const fn passes(&self) -> bool {
        matches!(
            self,
            Self::Detect | Self::Slow { .. } | Self::Challenge { .. }
        )
    }

    /// The name of the action in a policy, a record and a metric.
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Detect => "detect",
            Self::Block { .. } => "block",
            Self::Divert { .. } => "divert",
            Self::Slow { .. } => "slow",
            Self::Respond { .. } => "respond",
            Self::Challenge { .. } => "challenge",
        }
    }

    /// How long the stage lasts at the most, in ticks. A `detect` stage
    /// lasts as long as the score keeps it.
    pub const fn hold_ticks(&self) -> Option<u32> {
        match self {
            Self::Detect => None,
            Self::Block { hold_ticks, .. }
            | Self::Divert { hold_ticks, .. }
            | Self::Slow { hold_ticks, .. }
            | Self::Respond { hold_ticks, .. }
            | Self::Challenge { hold_ticks, .. } => Some(*hold_ticks),
        }
    }
}
