//! The admin server.
//!
//! One process serves the admin API and the web UI over TLS. It compiles and
//! tests proposed policies, keeps every published version, and signs the
//! snapshots that proxies follow. No change becomes active without a second
//! person. and `docs/admin.md`.

pub mod accounts;
pub mod api;
pub mod clickhouse;
pub mod cluster;
pub mod config;
pub mod destinations;
pub mod feed;
pub mod fleet;
pub mod groups;
pub mod history;
pub mod hooks;
pub mod journal;
mod judgment;
pub mod live;
pub mod map;
#[cfg(not(fuzzing))]
mod oidc;
#[cfg(fuzzing)]
pub mod oidc;
mod openapi;
mod order;
mod packs;
pub mod policies;
#[cfg(not(fuzzing))]
mod provider_http;
#[cfg(fuzzing)]
pub mod provider_http;
pub mod runtime;
mod scores;
pub mod server;
pub mod sessions;
#[cfg(test)]
#[path = "../../arkgate-state/src/slow.rs"]
mod slow;
mod suggest;
pub mod syslog;
pub mod tls;

use std::time::{SystemTime, UNIX_EPOCH};

pub use arkgate_state::Result;

pub(crate) fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Random bytes as lowercase hex.
pub(crate) fn random_hex(bytes: usize) -> Result<String> {
    let mut data = vec![0; bytes];
    openssl::rand::rand_bytes(&mut data)?;
    Ok(hex(&data))
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub(crate) fn unhex(text: &str) -> Option<Vec<u8>> {
    if !text.is_ascii() || !text.len().is_multiple_of(2) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).ok())
        .collect()
}
