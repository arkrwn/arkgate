#![no_main]

// A signed-in viewer sends the question, and the stored lines hold paths and
// headers that clients chose. Neither may make a search panic. The input is
// the question, a zero byte, and the content of one hour of history.

use arkgate_admin::history::{History, Query};
use libfuzzer_sys::fuzz_target;
use std::{path::PathBuf, sync::OnceLock};

const NOW: u64 = 1_800_000_000;

fn history() -> &'static (PathBuf, History) {
    static HISTORY: OnceLock<(PathBuf, History)> = OnceLock::new();
    HISTORY.get_or_init(|| {
        let dir = std::env::temp_dir().join(format!("arkgate-fuzz-history-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("a temporary directory");
        let history = History::open(&dir, 31).expect("a history");
        let file = dir
            .join("history")
            .join(format!("{}.jsonl", NOW - NOW % 3600));
        (file, history)
    })
}

fuzz_target!(|data: &[u8]| {
    let (question, stored) = match data.iter().position(|byte| *byte == 0) {
        Some(at) => (&data[..at], &data[at + 1..]),
        None => (data, &[][..]),
    };
    let Ok(query) = serde_json::from_slice::<Query>(question) else {
        return;
    };
    let (file, history) = history();
    std::fs::write(file, stored).expect("the stored hour");
    if let Ok(Ok(answer)) = history.search(&query, NOW + 1800) {
        let _ = serde_json::to_vec(&answer);
    }
});
