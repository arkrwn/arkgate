//! Combined scoring: one score per client from several inputs. Experimental, and off unless the policy has the block.

use serde::{Deserialize, Serialize};

use crate::model::Mode;

/// The `scoring` block of a policy.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct Scoring {
    /// `shadow` when unset: stages are recorded and nothing is enforced.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<Mode>,
    /// A duration such as `"10m"`, which is also the default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub half_life: Option<String>,
    /// An input that is not named is off, and at least one is needed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inputs: Vec<ScoringInput>,
    /// Up to 4, each entering and leaving above the one before.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stages: Vec<ScoringStage>,
    /// The subject of a verified token gets a score of its own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<ScoringSubject>,
    /// The network of an address gets a score of its own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<ScoringNetwork>,
    /// Whether the replicas of the proxy share the inputs of a score.
    #[serde(default, skip_serializing_if = "crate::model::FlowScope::is_local")]
    pub scope: crate::model::FlowScope,
    /// Clients of many addresses that are one program are seen as one
    /// campaign.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub campaign: Option<ScoringCampaign>,
    /// A client that sends one request at a time and thinks between them
    /// is seen.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rhythm: Option<ScoringRhythm>,
}

/// When a client has the rhythm of something that thinks between its
/// requests. Each value has a default.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct ScoringRhythm {
    /// The fewest pauses in a row, 5 to 500. Defaults to 12.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run: Option<u32>,
    /// The least pause between an answer and the next request, such as
    /// `"500ms"`, which is also the default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pause: Option<String>,
    /// The longest pause, such as `"60s"`, which is also the default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle: Option<String>,
    /// By how many percent a pause differs from the one before it to count
    /// as varied, 0 to 400. Defaults to 30.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spread: Option<u32>,
}

/// When the clients with one signature are a campaign. Each
/// value has a default.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct ScoringCampaign {
    /// A duration such as `"10m"`, which is also the default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window: Option<String>,
    /// The fewest different addresses, 2 to 100. Defaults to 5.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clients: Option<u32>,
    /// The fewest requests of them with an input of the score. Defaults to
    /// 20.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_samples: Option<u32>,
    /// The least part of their requests with an input, in percent, 1 to
    /// 100. Defaults to 50.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub share: Option<u32>,
}

/// The score of a verified subject.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct ScoringSubject {
    /// A request of a subject that no stage holds is not held by the stage
    /// of its address or of its network.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub spares: bool,
}

/// The score of a network.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct ScoringNetwork {
    /// A stage of the network holds every address of it. Without it a stage
    /// holds only an address that does again what the network is held for.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub whole: bool,
}

/// What a request can add to the score of its client.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ScoringInputId {
    /// A rule of the policy stopped the request.
    RuleBlock,
    /// The imported CRS stopped the request.
    CrsBlock,
    /// A rate limit stopped the request.
    RateLimited,
    /// A sequence flow refused the request.
    FlowRefused,
    /// The request went to a honeypot.
    Honeypot,
    /// The strict HTTP check refused the request.
    StrictHttp,
    /// `auth-failure-burst` of the behavior block fired.
    AuthFailureBurst,
    /// `credential-stuffing` of the behavior block fired.
    CredentialStuffing,
    /// `enumeration` of the behavior block fired.
    Enumeration,
    /// `sequential-id` of the behavior block fired.
    SequentialId,
    /// `object-probing` of the behavior block fired.
    ObjectProbing,
    /// `object-spread` of the behavior block fired.
    ObjectSpread,
    /// A sequence flow refused the request as `forged` or `actor`.
    FlowForged,
    /// A sequence flow refused the request as `out-of-sequence` or `no-journey`.
    FlowSkipped,
    /// A sequence flow refused the request as `repeated`, `ended` or `exhausted`.
    FlowReplayed,
    /// A sequence flow refused the request as `too-early`.
    FlowRushed,
    /// A sequence flow refused the request as `mismatch`.
    FlowTampered,
    /// A sequence flow refused the request as `outside` a guard.
    FlowOutside,
    /// `identity-change` of the behavior block fired.
    IdentityChange,
    /// `unusual-order` of the behavior block fired.
    UnusualOrder,
    /// The request touched a trap of the `traps` block.
    Trap,
    /// The request carried a canary credential of the `traps` block.
    Canary,
    /// The request followed a lure of the `traps` block.
    Lure,
    /// `route-sweep` of the behavior block fired.
    RouteSweep,
    /// `input-probing` of the behavior block fired.
    InputProbing,
    /// `access-probing` of the behavior block fired.
    AccessProbing,
    /// `parameter-probing` of the behavior block fired.
    ParameterProbing,
    /// The request had another input while the clients with its signature
    /// were a campaign.
    Campaign,
    /// A stage of the block answered, diverted or refused the request: the client goes on while it is held.
    Persistence,
    /// The request had another input while its client sent one request at
    /// a time with pauses to think between them.
    Rhythm,
    /// The request said that it was an agent of the `agents` block and had
    /// no signature of that agent that is good.
    FalseAgent,
    /// The request asked for an object that an answer of the application
    /// gave to another client and not to this one.
    ObjectForeign,
    /// The request asked for an object that no answer gave to anybody,
    /// from a client that the application had told which ones it has.
    ObjectUngiven,
    /// The request came on a connection with a shape that the `shapes`
    /// node of the `behavior` block lists.
    ShapeListed,
    /// The request is of a session that came with another shape, or under
    /// the name of another program, than the one that it began with.
    ShapeChanged,
    /// The request named a browser on a connection that is not one of
    /// that browser, and had another input.
    FalseBrowser,
    /// The request had text for a model that no reader sees, or the marks
    /// that separate the turns of a conversation inside a model, on a
    /// route with a `prompt` node.
    PromptInjected,
    /// The request was one more of a row of prompts of its client that
    /// are each the one before with a part of it changed.
    PromptVaried,
    /// The request came from a client that is over a budget of the
    /// `prompts` node.
    PromptOver,
    /// The answer to the request carried a mark of the `prompts` node.
    PromptLeaked,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct ScoringInput {
    pub id: ScoringInputId,
    /// What one request with this input adds, 1 to 100.
    pub weight: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct ScoringStage {
    /// The score at which a client enters the stage, up to 1000.
    pub enter: u32,
    /// The score at which it leaves again, at most half of `enter`.
    pub leave: u32,
    pub action: ScoringAction,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct ScoringAction {
    pub kind: ScoringActionKind,
    /// A reason code such as `SCORE_BLOCK`.
    pub reason: String,
    /// The status of a `block`, 400 to 599. Defaults to 429.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    /// The upstream of a `divert`, which must be a honeypot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream: Option<String>,
    /// How long a stage that acts lasts at the most, such as `"10m"`.
    /// Defaults to 10 minutes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hold: Option<String>,
    /// How long a `slow` holds a request before it goes on, such as
    /// `"2s"`, which is also the default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delay: Option<String>,
    /// Up to this much more, drawn for each request. None by default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jitter: Option<String>,
    /// The body of a `respond`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
    /// The media type of that body.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    /// The zero bits that a `challenge` asks for, 8 to 26. Defaults to
    /// 18.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bits: Option<u32>,
    /// How long a proof is good for, such as `"5m"`, which is also the
    /// default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ScoringActionKind {
    /// Record only.
    Detect,
    /// Answer locally with a status and the reason code.
    Block,
    /// Send the request to a honeypot upstream.
    Divert,
    /// Hold the request for a while and then let it go on.
    Slow,
    /// Answer locally with a status and a body that the policy wrote.
    Respond,
    /// Ask the client for work before its requests go on.
    Challenge,
}
