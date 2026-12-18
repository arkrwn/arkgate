#![no_main]

// The answer of the identity provider, read by a small HTTP client of our own.

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = arkgate_admin::provider_http::parse_bytes(data);
});
