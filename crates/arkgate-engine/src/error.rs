// contract

use thiserror::Error;

/// Errors returned by the engine.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum EngineError {
    /// The feature is declared in the contracts but its task has not landed.
    #[error("not implemented yet: {0}")]
    NotImplemented(&'static str),

    /// A pattern in the compiled policy could not be built.
    #[error("invalid pattern `{pattern}`: {message}")]
    InvalidPattern { pattern: String, message: String },

    /// The request cannot be normalized and must be rejected.
    #[error("request rejected during normalization: {0}")]
    Rejected(&'static str),
}
