#![no_main]

// The proxy checks the wire framing against the parsed header before anything
// else looks at a request. The input is read as a raw request, and the parsed
// header is built from the same bytes.

use arkgate_proxy::strict::validate;
use libfuzzer_sys::fuzz_target;
use pingora_http::RequestHeader;

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let mut lines = text.split("\r\n");
    let start = lines.next().unwrap_or_default();
    let mut words = start.split(' ');
    let method = words.next().unwrap_or("GET");
    let path = words.next().unwrap_or("/");
    let Ok(mut header) = RequestHeader::build(method, path.as_bytes(), None) else {
        return;
    };
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            let _ = header.append_header(name.trim().to_string(), value.trim().to_string());
        }
    }
    let _ = validate(&header, data);
});
