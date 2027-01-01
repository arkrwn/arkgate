//! The `traps` block of a policy, and the `answers`
//! block.
//!
//! A trap is a thing that no client of the application asks for: a path
//! that nothing links to, a parameter that the application never reads, a
//! credential that was never given out. A request that touches one says
//! what its sender is doing. A lure is a trap that the proxy itself
//! names, where a person does not look.

use serde::{Deserialize, Serialize};

use crate::model::Mode;

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct Traps {
    /// `shadow` records a request that touches a trap and lets it pass.
    #[serde(default)]
    pub mode: Mode,
    /// The status of the answer to a trap, 404 when it is absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    /// Paths that are a trap, each as a whole.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
    /// Every path under one of these is a trap.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub prefixes: Vec<String>,
    /// Names of query parameters that the application does not have.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub parameters: Vec<String>,
    /// Names of request headers that no client of the application sends.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub headers: Vec<String>,
    /// Names of cookies that the application never sets.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cookies: Vec<String>,
    /// Canary credentials: values that were never given to a client.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub credentials: Vec<String>,
    /// Paths that are answered with a file that is not real.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub decoys: Vec<Decoy>,
    /// Paths that the proxy names in its answers.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lures: Vec<Lure>,
}

/// A path that is answered by the proxy with a fixed body, as if a file
/// had been left there.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct Decoy {
    pub path: String,
    /// 200 when it is absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    /// `text/plain` when it is absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    pub body: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct Lure {
    pub kind: LureKind,
    /// The paths of the lure start with this text.
    pub path: String,
    /// The name of the header, for the kind `header` only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The words before the path, for the kind `html` only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LureKind {
    Header,
    Html,
    Robots,
}

/// One face for the refusals of the proxy.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct Answers {
    /// The status of every refusal whose own status is not in `keep`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    /// The statuses that stay what they are.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub keep: Vec<u16>,
    /// The body of a refusal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
    /// The media type of `body`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    /// Headers of a refusal.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub headers: Vec<AnswerHeader>,
    /// How long a refusal is held at the least, such as `"40ms"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delay: Option<String>,
    /// How much longer at the most, chosen for each refusal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jitter: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct AnswerHeader {
    pub name: String,
    pub value: String,
}
