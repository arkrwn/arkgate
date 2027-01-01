//! The `agents` block of a policy: the programs that sign their
//! requests, and what the proxy does with a request that says it is one of
//! them. Experimental.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct Agents {
    /// The scheme of the address that an agent asked for: `https` when it
    /// is absent, or `http`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scheme: Option<String>,
    /// How far the clock of an agent may be off, such as `"1m"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skew: Option<String>,
    /// The longest that a signature may say it is good for, such as
    /// `"24h"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_age: Option<String>,
    /// The request header in which an upstream gets the name of a
    /// verified agent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forward: Option<String>,
    /// What a request gets that says it is one of the agents and has no
    /// signature of it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub impostor: Option<Impostor>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub agents: Vec<Agent>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct Impostor {
    pub action: AgentAction,
    /// The status of a refusal, 403 when it is absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
}

/// What happens to a request: it is recorded and goes on, or it is
/// refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AgentAction {
    #[default]
    Detect,
    Block,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct Agent {
    pub name: String,
    /// The Ed25519 public keys that the agent signs with, each as the `x`
    /// of its JWK.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub keys: Vec<String>,
    /// Words of a `User-Agent` that only this agent has.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub user_agents: Vec<String>,
    /// `block` refuses every request of this agent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<AgentAction>,
    /// The status of that refusal, 403 when it is absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    /// `false` keeps the client score away from a verified request of the
    /// agent: it is neither counted nor held.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scored: Option<bool>,
}
