#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    use arkgate_engine::ir::{BodyFailure, BodyPolicy};
    let policy = BodyPolicy {
        content_type: "application/json".into(),
        max_bytes: 8192,
        max_keys: None,
        max_depth: 16,
        max_inspect_ms: 10,
        on_oversize: BodyFailure::Block { status: 413 },
        on_unparseable: BodyFailure::Block { status: 400 },
        schema: None,
    };
    let _ = arkgate_engine::body::parse(&policy, "application/json", data);
});
