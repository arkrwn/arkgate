#![no_main]

// A policy that is written in one format and read back in another must be the
// same policy. The hash of a compiled policy is what the snapshots sign, so a
// field that one format drops would silently change what a proxy enforces.

use arkgate_config::{Format, formats};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &str| {
    check(data);
    // The same text inside a `behavior` block.
    check(&format!("schema-version 1\nbehavior {{\n{data}\n}}\n"));
    // The same text as the children of a `flow` and of one of its steps.
    check(&format!("schema-version 1\nflow \"f\" {{\n{data}\n}}\n"));
    check(&format!(
        "schema-version 1\nflow \"f\" {{\nmode \"shadow\"\nexpires \"1m\"\nstep \"s\" route=\"r\" {{\n{data}\n}}\n}}\n"
    ));
});

fn check(data: &str) {
    let Ok(policy) = formats::parse(Format::Kdl, data) else {
        return;
    };
    for format in [Format::Json, Format::Toml] {
        let Ok(text) = formats::serialize(format, &policy) else {
            panic!("a parsed policy cannot be written as {format:?}");
        };
        let again = match formats::parse(format, &text) {
            Ok(again) => again,
            Err(error) => panic!("the {format:?} form of a policy does not parse: {error}"),
        };
        assert_eq!(policy, again, "the {format:?} form is a different policy");
    }
}
