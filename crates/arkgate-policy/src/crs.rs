//! Offline import results. Runtime code only consumes the program.
// contract
use arkgate_engine::crs::Program;
use serde::Serialize;
use std::num::NonZeroU32;

#[derive(Debug, Serialize)]
pub struct Report {
    /// Whether attack rules keep their XML attribute targets.
    pub xml_attributes: bool,
    /// The highest paranoia level that was translated. Level 1 is not
    /// written, so a report at level 1 keeps the form it had before levels.
    #[serde(skip_serializing_if = "is_first_level")]
    pub paranoia_level: u8,
    /// The setup values that the import was given, as `name=value`. Empty
    /// and not written when there are none.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub setup: Vec<String>,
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
    Skipped {
        reason: String,
    },
    /// A rule that only steers other rules. It never scores.
    Control {
        effect: String,
    },
}

fn is_first_level(level: &u8) -> bool {
    *level == 1
}

pub mod import;
