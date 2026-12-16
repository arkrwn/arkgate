#![no_main]

// The admin role compiles and tests a policy before anybody can approve it.
// That is the deepest thing an authenticated editor can send, so it gets its
// own target.

use arkgate_admin::{config::Config, journal::Journal, policies::Policies};
use arkgate_config::Format;
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

const FIRST: &str = "schema-version 1
route \"app\" {
    match path-prefix=\"/\"
    upstream \"app\"
    on-engine-error \"fail-closed\"
}
";

fn policies() -> &'static Policies {
    static POLICIES: OnceLock<Policies> = OnceLock::new();
    POLICIES.get_or_init(|| {
        let dir = std::env::temp_dir().join(format!("arkgate-fuzz-admin-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("files")).expect("a temporary directory");
        std::fs::write(dir.join("policy.kdl"), FIRST).expect("the first policy");
        let mut config = Config::parse(
            Format::Kdl,
            "state \"admin\"\nstore \"store\"\nfiles \"files\"\ninitial \"policy.kdl\"\nbind \"127.0.0.1:443\"\n",
        )
        .expect("a valid admin configuration");
        config.state = dir.join("admin");
        config.store = dir.join("store");
        config.files = dir.join("files");
        config.initial = Some(dir.join("policy.kdl"));
        std::fs::create_dir_all(&config.state).expect("the state directory");
        let journal = Journal::open(&config.state).expect("an audit log");
        Policies::open(&config, &journal).expect("the admin policy state")
    })
}

fuzz_target!(|data: &str| {
    let _ = policies().check(data);
});
