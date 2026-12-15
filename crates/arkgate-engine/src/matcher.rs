//! String matching for compiled policies.

use crate::error::EngineError;
use crate::ir::StrMatch;

/// A [`StrMatch`] prepared for repeated evaluation.
///
/// Regular expressions are compiled once here, with a size limit, by an
/// engine that guarantees linear time matching.
#[derive(Debug, Clone)]
pub struct Matcher {
    _private: (),
}

impl Matcher {
    /// Prepares a matcher. Fails when a pattern is invalid or too large.
    pub fn new(_spec: &StrMatch) -> Result<Self, EngineError> {
        Err(EngineError::NotImplemented("matcher::Matcher::new"))
    }

    /// Returns true when `haystack` matches.
    pub fn is_match(&self, _haystack: &str) -> bool {
        false
    }
}
