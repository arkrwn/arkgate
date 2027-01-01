//! Arkgate policy compiler.
//!
//! Turns a configuration [`arkgate_config::Policy`] into an
//! [`arkgate_engine::CompiledPolicy`], then runs the tests embedded in the
//! policy. A policy that fails any step never becomes a snapshot.
//!
//! Module ownership: `error` holds contracts and is changed by the maintainer
//! only. `compile`, `hash`, and `selftest` belong to their tasks.

pub mod compile;
pub mod crs;
pub mod error;
pub mod hash;
pub mod krakend;
pub mod openapi;
pub mod packs;
pub mod selftest;

pub use error::{Diagnostic, PolicyError};
