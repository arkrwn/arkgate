//! Arkgate WAF engine.
//!
//! This crate performs no I/O and does not depend on any proxy framework.
//! It receives a [`RequestView`] and a compiled policy and returns a
//! [`Decision`].
//!
//! Module ownership: `decision`, `error`, `ir`, and `request` hold contracts
//! and are changed by the maintainer only. Every other module belongs to the
//! task that implements it.

pub mod agents;
pub mod body;
pub mod bot;
pub mod canary;
pub mod crs;
pub mod decision;
pub mod error;
pub mod eval;
pub mod given;
pub mod ir;
pub mod lists;
pub mod matcher;
pub mod multipart;
pub mod normalize;
pub mod prompts;
pub mod request;
pub mod scoring;
pub mod shapes;
pub mod sqli;
pub mod ssrf;
pub mod xml;
pub mod xss;

pub use decision::{Action, Decision, Mode, ReasonCode};
pub use error::EngineError;
pub use eval::{Engine, ResponseVerdict};
pub use ir::CompiledPolicy;
pub use request::{BodyView, ClientIdentity, RequestView};
