//! Rule packs: rules that ship with Arkgate and rules that its users share. A policy without a `packs` block is the policy it always
//! was.

use serde::{Deserialize, Serialize};

use crate::model::{Action, Condition, Mode, Rule, TestCase};

/// The `packs` block of a policy.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct Packs {
    /// The packs that the policy runs, in this order.
    #[serde(default, rename = "use", skip_serializing_if = "Vec::is_empty")]
    pub uses: Vec<PackUse>,
    /// Rules of those packs that the policy does not run, each as
    /// `<pack>.<rule>`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub off: Vec<String>,
}

impl Packs {
    pub fn is_empty(&self) -> bool {
        self.uses.is_empty() && self.off.is_empty()
    }
}

/// One `use` line of the `packs` block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct PackUse {
    /// The name of a pack, or of a folder for every pack in it: `default`
    /// or `community`.
    pub name: String,
    /// `shadow` makes every rule of the pack record only. Without it each
    /// rule runs in the mode that the pack gives it. There is no way to
    /// make a rule act that its author wrote to record: copy the rule into
    /// the policy for that.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<Mode>,
}

/// One file of the folder `rules`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct Pack {
    /// The name of the pack, which is also the name of its file.
    pub pack: String,
    /// `MAJOR.MINOR.PATCH`. A change that makes a rule match more requests
    /// raises the first or the second number.
    pub version: String,
    /// One line for a list.
    pub title: String,
    /// What the pack is for and what it can get wrong.
    pub description: String,
    pub author: String,
    /// An SPDX identifier. The folder takes `LicenseRef-Arkgate-1.0`, the
    /// license of the build, and Apache-2.0.
    pub license: String,
    pub rules: Vec<PackRule>,
    /// Requests that say what the rules match and what they leave alone.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tests: Vec<TestCase>,
}

/// A rule of a pack: a rule of a policy with words for the person who
/// decides whether to run it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct PackRule {
    pub id: String,
    #[serde(default)]
    pub mode: Mode,
    /// What the rule matches and why, in one or two sentences.
    pub about: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    pub when: Condition,
    pub action: Action,
}

impl PackRule {
    /// The rule as a policy has it, under the name `<pack>.<rule>`.
    pub fn rule(&self, pack: &str) -> Rule {
        Rule {
            id: format!("{pack}.{}", self.id),
            mode: self.mode,
            when: self.when.clone(),
            action: self.action.clone(),
        }
    }
}
