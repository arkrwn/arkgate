#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = arkgate_proxy::transform::check(data, 1 << 20);
});
