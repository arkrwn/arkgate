//! Offline import results. Runtime code only consumes the program.
// contract
use arkgate_engine::crs::Program;
use serde::Serialize;
use std::num::NonZeroU32;

#[derive(Debug, Serialize)]
pub struct Report {
    pub program: Program,
    pub entries: Vec<Entry>,
}

#[derive(Debug, Serialize)]
pub struct Entry {
    pub file: String,
    pub line: usize,
    pub id: Option<NonZeroU32>,
    pub phase: Option<u8>,
    pub outcome: Outcome,
}

#[derive(Debug, Serialize)]
#[serde(tag = "status", rename_all = "kebab-case")]
pub enum Outcome {
    Translated,
    Skipped { reason: String },
}

pub mod import;
