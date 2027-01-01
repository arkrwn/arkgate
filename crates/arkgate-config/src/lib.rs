//! Arkgate configuration model.
//!
//! There is exactly one model, defined in [`model`]. KDL, JSON, and TOML are
//! three serializations of it and no feature exists in only one of them.
//!
//! Module ownership: `error` and `model` hold contracts and are changed by
//! the maintainer only. `formats` and `kdl` belong to their tasks.

pub mod agent;
pub mod error;
pub mod formats;
pub mod grpc;
pub mod kdl;
pub mod model;
pub mod pack;
pub mod scoring;
pub mod trap;

pub use error::ConfigError;
pub use formats::Format;
pub use model::Policy;

/// The configuration schema version this crate reads and writes.
pub const SCHEMA_VERSION: u32 = 1;
