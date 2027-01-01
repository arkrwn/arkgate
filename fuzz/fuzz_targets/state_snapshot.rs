#![no_main]

use arkgate_state::Reader;
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

// A public key for the verifier. It is not a secret, and no signature in the
// input can match it by chance.
const KEY: &str = "-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAJtpT/+INrpF7glQMbHUv8ytMtm2C0gJhX//b/YBpYqY=
-----END PUBLIC KEY-----
";

fn reader() -> &'static Reader {
    static READER: OnceLock<Reader> = OnceLock::new();
    READER.get_or_init(|| {
        let dir = std::env::temp_dir().join(format!("arkgate-fuzz-state-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("a temporary directory");
        let key = dir.join("signing.pub");
        std::fs::write(&key, KEY).expect("the test key");
        Reader::open(&dir, &key).expect("a reader for the test key")
    })
}

fuzz_target!(|data: &[u8]| {
    let _ = reader().verify(data);
});
