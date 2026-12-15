//! Mapping between KDL 2.0.0 documents and the model.
//!
//! The KDL shape follows the examples in section 11 of `DESIGN.md`. JSON and
//! TOML need no mapping because they use the serde representation.

use crate::error::ConfigError;
use crate::model::Policy;

/// Parses a KDL document into a policy, with line and column on errors.
pub fn from_str(_input: &str) -> Result<Policy, ConfigError> {
    Err(ConfigError::NotImplemented("kdl::from_str"))
}

/// Writes a policy as a KDL document that [`from_str`] parses back to an equal policy.
pub fn to_string(_policy: &Policy) -> Result<String, ConfigError> {
    Err(ConfigError::NotImplemented("kdl::to_string"))
}
