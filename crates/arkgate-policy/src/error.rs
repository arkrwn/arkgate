// contract

use thiserror::Error;

/// One problem found in a policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diagnostic {
    /// Where the problem is, as a path into the model, for example
    /// `routes[auth-login].rate-limits[login-per-ip].per`.
    pub location: String,
    pub message: String,
}

/// Errors returned by the policy compiler.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum PolicyError {
    /// The feature is declared in the contracts but its task has not landed.
    #[error("not implemented yet: {0}")]
    NotImplemented(&'static str),

    /// The policy is invalid. Every problem found is reported, not only the first.
    #[error("policy is invalid ({} problem(s))", .0.len())]
    Invalid(Vec<Diagnostic>),

    /// One or more embedded tests failed.
    #[error("{} embedded test(s) failed", .0.len())]
    TestsFailed(Vec<Diagnostic>),
}
