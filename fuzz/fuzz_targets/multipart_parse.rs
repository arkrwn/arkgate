#![no_main]

use arkgate_engine::multipart::{Limits, parse};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // The first line is the media type, the rest is the body.
    let split = data.iter().position(|&b| b == b'\n').unwrap_or(data.len());
    let (content_type, body) = data.split_at(split);
    if let Ok(parts) = parse(content_type, body, Limits::default()) {
        let total: usize = parts.iter().map(|part| part.data.len()).sum();
        assert!(total <= body.len());
    }
});
