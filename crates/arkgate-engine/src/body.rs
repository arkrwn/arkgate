//! Bounded JSON and form body parsing, JSON Pointer lookup, and schema validation.

use crate::error::EngineError;
use crate::ir::{BodyPolicy, Schema};

/// A body parsed within the limits of a [`BodyPolicy`].
#[derive(Debug, Clone, PartialEq)]
pub struct ParsedBody {
    _private: (),
}

/// Why a body could not be used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BodyError {
    /// The declared media type does not match the route.
    ContentTypeMismatch,
    /// The body is not valid for its media type, or exceeds a depth or key limit.
    Unparseable,
}

/// Parses a buffered body according to the route policy.
pub fn parse(
    _policy: &BodyPolicy,
    _content_type: &str,
    _data: &[u8],
) -> Result<Result<ParsedBody, BodyError>, EngineError> {
    Err(EngineError::NotImplemented("body::parse"))
}

impl ParsedBody {
    /// Looks up a value by RFC 6901 JSON Pointer.
    pub fn pointer(&self, _pointer: &str) -> Option<&serde_json::Value> {
        None
    }

    /// Returns true when any of `keys` appears as an object key at any depth.
    pub fn has_key_anywhere(&self, _keys: &[String]) -> bool {
        false
    }

    /// Validates the body against a schema. Returns the pointer of the first violation.
    pub fn validate(&self, _schema: &Schema) -> Result<(), String> {
        Ok(())
    }
}
