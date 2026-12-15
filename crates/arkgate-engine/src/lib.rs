//! Arkgate WAF engine.
//!
//! This crate performs no I/O and does not depend on any proxy framework.
//! It receives a [`RequestView`] and a compiled policy and returns a
//! [`Decision`]. See `docs/adr/0002-engine-independent-of-proxy.md`.
//!
//! Module ownership: `decision`, `error`, `ir`, and `request` hold contracts
//! and are changed by the captain only. Every other module belongs to the
//! task that implements it.

pub mod body;
pub mod crs;
pub mod decision;
pub mod error;
pub mod eval;
pub mod ir;
pub mod matcher;
pub mod multipart;
pub mod normalize;
pub mod request;
pub mod sqli;
pub mod xml;
pub mod xss;

pub use decision::{Action, Decision, Mode, ReasonCode};
pub use error::EngineError;
pub use eval::{Engine, ResponseVerdict};
pub use ir::CompiledPolicy;
pub use request::{BodyView, ClientIdentity, RequestView};
