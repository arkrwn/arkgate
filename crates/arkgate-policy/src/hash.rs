//! Content hash of a compiled policy.

use arkgate_engine::CompiledPolicy;
use sha2::{Digest, Sha256};

use crate::error::{Diagnostic, PolicyError};

/// Returns the lowercase hex SHA-256 of the canonical JSON form of a policy.
///
/// The same policy written in KDL, JSON, or TOML must produce the same hash.
/// The canonical form is the compact `serde_json` serialization, whose field
/// order follows the type definitions and is therefore stable.
pub fn policy_hash(policy: &CompiledPolicy) -> Result<String, PolicyError> {
    let bytes = serde_json::to_vec(policy).map_err(|error| {
        PolicyError::Invalid(vec![Diagnostic {
            location: String::new(),
            message: format!("policy cannot be serialized: {error}"),
        }])
    })?;
    let digest = Sha256::digest(&bytes);
    let mut hex = String::with_capacity(64);
    for byte in digest.iter() {
        hex.push_str(&format!("{byte:02x}"));
    }
    Ok(hex)
}
