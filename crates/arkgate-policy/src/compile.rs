//! Validation and compilation of the configuration model.

use std::path::Path;

use arkgate_config::model::Policy;
use arkgate_engine::CompiledPolicy;

use crate::error::PolicyError;

/// Validates a policy and compiles it to the engine representation.
///
/// `base_dir` is the directory that relative schema paths resolve against.
/// All problems are collected and returned together.
pub fn compile(_policy: &Policy, _base_dir: &Path) -> Result<CompiledPolicy, PolicyError> {
    Err(PolicyError::NotImplemented("compile::compile"))
}
