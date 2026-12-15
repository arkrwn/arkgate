//! Reading and writing the model in each supported format.

use crate::error::ConfigError;
use crate::model::Policy;

/// A configuration serialization format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Kdl,
    Json,
    Toml,
}

impl Format {
    /// Picks a format from a file extension without the dot, case-insensitive.
    pub fn from_extension(_extension: &str) -> Result<Self, ConfigError> {
        Err(ConfigError::NotImplemented(
            "formats::Format::from_extension",
        ))
    }
}

/// Parses a policy. Errors carry a line and column when the format provides one.
pub fn parse(_format: Format, _input: &str) -> Result<Policy, ConfigError> {
    Err(ConfigError::NotImplemented("formats::parse"))
}

/// Serializes a policy. The output of each format parses back to an equal policy.
pub fn serialize(_format: Format, _policy: &Policy) -> Result<String, ConfigError> {
    Err(ConfigError::NotImplemented("formats::serialize"))
}
