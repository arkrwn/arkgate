// contract

use thiserror::Error;

/// Errors returned while reading or writing configuration.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ConfigError {
    /// The feature is declared in the contracts but its task has not landed.
    #[error("not implemented yet: {0}")]
    NotImplemented(&'static str),

    /// The input is not valid in its format, or does not fit the model.
    ///
    /// `line` and `column` are 1-based and point into the input when known.
    #[error("{message}")]
    Invalid {
        message: String,
        line: Option<u32>,
        column: Option<u32>,
    },

    /// The file extension does not map to a supported format.
    #[error("unsupported configuration format: {0}")]
    UnsupportedFormat(String),
}
