//! Content hash of a compiled policy.

use arkgate_engine::CompiledPolicy;

use crate::error::PolicyError;

/// Returns the lowercase hex SHA-256 of the canonical JSON form of a policy.
///
/// The same policy written in KDL, JSON, or TOML must produce the same hash.
pub fn policy_hash(_policy: &CompiledPolicy) -> Result<String, PolicyError> {
    Err(PolicyError::NotImplemented("hash::policy_hash"))
}
