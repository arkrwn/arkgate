//! Runs the tests embedded in a policy against its compiled form.

use arkgate_config::model::TestCase;
use arkgate_engine::CompiledPolicy;

use crate::error::PolicyError;

/// Runs every test case. Returns `PolicyError::TestsFailed` listing each failure.
///
/// `now` is Unix time in seconds, used for exception expiry.
pub fn run(_policy: &CompiledPolicy, _tests: &[TestCase], _now: u64) -> Result<(), PolicyError> {
    Err(PolicyError::NotImplemented("selftest::run"))
}
