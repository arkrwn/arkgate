#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &str| {
    if let Ok(path) = arkgate_engine::normalize::path(data) {
        assert!(path.starts_with('/'));
        assert!(!path.split('/').any(|segment| segment == ".."));
    }
});
