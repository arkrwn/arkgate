#![no_main]

use arkgate_proxy::ws::{Event, Parser, ProtocolError};
use libfuzzer_sys::fuzz_target;

const MAX_INPUT: usize = 8192;
const MAX_FRAME: usize = 1024;
const MAX_MESSAGE: u64 = 4096;
const MAX_FRAGMENTS: u64 = 128;
const MAX_CONTROLS: u64 = 4;

type Outcome = (Vec<Event>, Option<ProtocolError>);

fn run(bytes: &[u8], mode: u8) -> Outcome {
    let mut parser = Parser::new(MAX_FRAME, MAX_MESSAGE, MAX_FRAGMENTS, MAX_CONTROLS);
    let mut events = Vec::new();
    let mut offset = 0;
    let mut state = mode as usize | 1;
    while offset < bytes.len() {
        let width = match mode {
            0 => bytes.len() - offset,
            1 => 1,
            _ => {
                state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
                1 + state % 17
            }
        };
        let end = (offset + width).min(bytes.len());
        let result = parser.feed(&bytes[offset..end], |event| events.push(event));
        if let Some(error) = result.error {
            let count = events.len();
            let again = parser.feed(&[], |event| events.push(event));
            assert_eq!(again.consumed, 0);
            assert_eq!(again.error, Some(error.clone()));
            assert_eq!(events.len(), count);
            return (events, Some(error));
        }
        offset = end;
    }
    if let Err(error) = parser.finish() {
        return (events, Some(error));
    }
    (events, None)
}

fuzz_target!(|data: &[u8]| {
    if data.is_empty() {
        return;
    }
    let bytes = &data[1..data.len().min(MAX_INPUT)];
    let mode = data[0] % 3;
    let whole = run(bytes, 0);
    let split = run(bytes, mode);
    assert_eq!(whole, split);
});
