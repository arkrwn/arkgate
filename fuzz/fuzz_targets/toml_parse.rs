#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &str| {
    let _ = arkgate_config::formats::parse(arkgate_config::Format::Toml, data);
});
