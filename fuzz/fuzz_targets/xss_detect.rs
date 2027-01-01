#![no_main]

use arkgate_engine::xss::html5::{Context, Tokenizer};
use arkgate_engine::xss::{is_xss, is_xss_in_context};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut any = false;
    for context in Context::ALL {
        // The tokenizer must end, and its tokens must not hold more bytes
        // than it could have read.
        let mut tokenizer = Tokenizer::new(data, context);
        let mut tokens = 0usize;
        while tokenizer.next_token() {
            assert!(tokenizer.token().len() <= data.len());
            tokens += 1;
            assert!(tokens <= 2 * data.len() + 2);
        }
        any |= is_xss_in_context(data, context);
    }
    assert_eq!(is_xss(data), any);
});
