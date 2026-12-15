//! Request normalization. See section 10 of `DESIGN.md`.

use crate::error::EngineError;

/// Normalizes a raw request path.
///
/// Rules: one percent-decoding pass, reject invalid encoding and NUL bytes,
/// resolve `.` and `..` segments without escaping the root, and merge
/// repeated slashes. The result always starts with `/`.
pub fn path(_raw: &str) -> Result<String, EngineError> {
    Err(EngineError::NotImplemented("normalize::path"))
}

/// Splits and decodes a raw query string into pairs, keeping duplicates in order.
///
/// Rules: one percent-decoding pass per key and value, `+` decodes to a
/// space, and invalid encoding is rejected.
pub fn query(_raw: &str) -> Result<Vec<(String, String)>, EngineError> {
    Err(EngineError::NotImplemented("normalize::query"))
}
