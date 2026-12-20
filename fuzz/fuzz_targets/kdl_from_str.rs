#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &str| {
    let _ = arkgate_config::kdl::from_str(data);
    // The same text inside a `behavior` block and inside the node of a
    // route, so that their readers are reached from the first input on.
    let _ = arkgate_config::kdl::from_str(&format!(
        "schema-version 1\nbehavior {{\n{data}\n}}\n"
    ));
    let _ = arkgate_config::kdl::from_str(&format!(
        "schema-version 1\nroute \"r\" {{\nbehavior {data}\n}}\n"
    ));
});
