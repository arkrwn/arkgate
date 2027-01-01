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
    // The same text as the children of a `flow` and of one of its steps.
    let _ = arkgate_config::kdl::from_str(&format!(
        "schema-version 1\nflow \"f\" {{\n{data}\n}}\n"
    ));
    let _ = arkgate_config::kdl::from_str(&format!(
        "schema-version 1\nflow \"f\" {{\nmode \"shadow\"\nexpires \"1m\"\nstep \"s\" route=\"r\" {{\n{data}\n}}\n}}\n"
    ));
});
