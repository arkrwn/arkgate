#![no_main]

use arkgate_engine::crs::{Transaction, Transform};
use arkgate_engine::xml::Limits;
use libfuzzer_sys::fuzz_target;

const MEDIA: [&str; 5] = [
    "application/x-www-form-urlencoded",
    "application/json",
    "application/xml",
    "multipart/form-data",
    "text/plain",
];

const NAMES: [&str; 23] = [
    "base64Decode",
    "cmdLine",
    "compressWhitespace",
    "cssDecode",
    "hexEncode",
    "htmlEntityDecode",
    "jsDecode",
    "length",
    "lowercase",
    "normalizePath",
    "normalizePathWin",
    "removeCommentsChar",
    "removeNulls",
    "removeWhitespace",
    "replaceComments",
    "replaceNulls",
    "trim",
    "trimLeft",
    "trimRight",
    "uppercase",
    "urlDecode",
    "urlDecodeUni",
    "utf8toUnicode",
];

fuzz_target!(|data: &[u8]| {
    let Some((&choice, rest)) = data.split_first() else {
        return;
    };
    for name in NAMES {
        let transform = Transform::from_seclang(name).expect("known transformation");
        let output = transform.apply(rest);
        // The longest expansion is six output bytes per input byte.
        assert!(output.len() <= rest.len() * 6 + 20);
    }
    let headers = vec![
        (
            "Content-Type".to_string(),
            MEDIA[usize::from(choice) % MEDIA.len()].as_bytes().to_vec(),
        ),
        ("Cookie".to_string(), rest.to_vec()),
    ];
    let _ = Transaction::request(
        "POST",
        rest,
        "HTTP/1.1",
        &headers,
        Some(rest),
        Limits::default(),
    );
});
