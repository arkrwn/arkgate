//! Policy evaluation.

use crate::decision::Decision;
use crate::error::EngineError;
use crate::ir::CompiledPolicy;
use crate::request::RequestView;

/// A compiled policy prepared for evaluation.
///
/// Building an engine compiles every pattern once. Evaluation takes `&self`,
/// allocates as little as possible, and never blocks.
#[derive(Debug)]
pub struct Engine {
    _private: (),
}

impl Engine {
    /// Prepares a policy for evaluation.
    pub fn new(_policy: CompiledPolicy) -> Result<Self, EngineError> {
        Err(EngineError::NotImplemented("eval::Engine::new"))
    }

    /// Evaluates one request.
    ///
    /// `now` is Unix time in seconds and is used for exception expiry. Rate
    /// limits are not evaluated here until the limiter task lands.
    ///
    /// Order: global rules, then the first matching route's body policy,
    /// rules, in declaration order. The first enforced match that stops the
    /// request ends evaluation. Shadow matches are recorded and evaluation
    /// continues. An exception that matches and has not expired removes its
    /// rule from consideration for this request.
    pub fn evaluate(&self, _request: &RequestView<'_>, _now: u64) -> Result<Decision, EngineError> {
        Err(EngineError::NotImplemented("eval::Engine::evaluate"))
    }
}
