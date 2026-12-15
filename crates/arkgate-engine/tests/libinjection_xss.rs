//! Runs the upstream libinjection corpus against the XSS port.
//!
//! The fixtures in `tests/libinjection/xss/` come from libinjection tag
//! `v4.0.3`, commit `40946c5c6a0800a6d6c77d829635e66a6353a934`:
//!
//! - `test-html5-*.txt` (from `tests/`): tokenizer cases, checked the way
//!   `src/testdriver.c` checks them.
//! - `test-xss-*.txt`: detection cases in the same format. Upstream ships
//!   none at this commit, but the runner handles them.
//! - `xss-*.txt` (from `data/`): attack samples, one per line, read the way
//!   `src/reader.c` reads them.
//!
//! Not committed: `data/xss-shazzer.txt` (7.9 MB) and
//! `data/tbd-xss-github-issue-68.txt` (upstream does not test it).
//!
//! One fixture differs from upstream: in `xss-xenotix.txt`, lines 883 and
//! 884, the UTF-8 bytes `E2 80 93` are written as `%E2%80%93`. The reader
//! decodes percent escapes, so the tested bytes are the same.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use arkgate_engine::xss::html5::{Context, Tokenizer};
use arkgate_engine::xss::is_xss;

/// Number of `test-html5-*.txt` files upstream ships.
const HTML5_CASES: usize = 167;
/// Number of `test-xss-*.txt` files upstream ships.
const XSS_CASES: usize = 0;
/// Number of committed `xss-*.txt` sample lists.
const SAMPLE_FILES: usize = 13;

/// Upstream `src/test-samples-xss-positive.sh` allows 20 missed samples over
/// all of `data/xss*`.
const UPSTREAM_MAX_MISSES: usize = 20;

/// Sample lines (1 based) that the C code at the pinned commit does not
/// detect. The port must miss the same lines and no others.
const KNOWN_MISSES: &[(&str, &[usize])] = &[
    // Quote tricks from html5sec.org tests 62 and 102.
    ("xss-html5secorg.txt", &[153, 159, 164, 171, 380]),
    // Entity encoded event handler names are not decoded.
    ("xss-updates-2025.txt", &[349, 350]),
];

/// The line buffer of the upstream tools holds 8191 bytes. A longer line
/// would be split there, so the fixtures must stay below it.
const MAX_LINE: usize = 8190;

fn fixture_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/libinjection/xss")
}

/// All fixture files as (name, content), sorted by name.
fn fixtures() -> Vec<(String, Vec<u8>)> {
    let dir = fixture_dir();
    let mut files = Vec::new();
    for entry in fs::read_dir(&dir).expect("fixture directory") {
        let path = entry.expect("directory entry").path();
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .expect("file name")
            .to_owned();
        let data = fs::read(&path).expect("fixture file");
        // The C tools read lines as C strings.
        assert!(!data.contains(&0), "{name}: NUL byte in fixture");
        files.push((name, data));
    }
    files.sort();
    files
}

/// Lines with their newline kept, like `fgets` returns them.
fn lines(data: &[u8]) -> impl Iterator<Item = &[u8]> {
    data.split_inclusive(|&b| b == b'\n')
}

/// `modp_rtrim` from `testdriver.c` and `reader.c`.
fn rtrim(mut s: &[u8]) -> &[u8] {
    while let [head @ .., b' ' | b'\n' | b'\t' | b'\r'] = s {
        s = head;
    }
    s
}

struct Case {
    input: Vec<u8>,
    expected: Vec<u8>,
}

/// `read_file` from `testdriver.c`: the three sections of a test file.
fn parse_case(name: &str, data: &[u8]) -> Case {
    let mut sections: [Vec<u8>; 3] = Default::default();
    let mut count = 0;
    for line in lines(data) {
        assert!(line.len() <= MAX_LINE, "{name}: line too long");
        if count == 0 && line == b"--TEST--\n" {
            count = 1;
        } else if count == 1 && line == b"--INPUT--\n" {
            count = 2;
        } else if count == 2 && line == b"--EXPECTED--\n" {
            count = 3;
        } else {
            assert!(count > 0, "{name}: text before --TEST--");
            sections[count - 1].extend_from_slice(line);
        }
    }
    assert_eq!(count, 3, "{name}: malformed test file");
    let [_, input, expected] = sections;
    Case {
        input: rtrim(&input).to_vec(),
        expected: rtrim(&expected).to_vec(),
    }
}

/// Test type 3 of `testdriver.c`: one `TYPE,length,text` line per token.
fn html5_output(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut tokenizer = Tokenizer::new(input, Context::DataState);
    while tokenizer.next_token() {
        let token = tokenizer.token();
        // The C driver prints the token with "%s", which stops at a NUL.
        let nul = token.iter().position(|&b| b == 0).unwrap_or(token.len());
        let header = format!("{},{},", tokenizer.token_type().as_str(), token.len());
        out.extend_from_slice(header.as_bytes());
        out.extend_from_slice(&token[..nul]);
        out.push(b'\n');
    }
    out
}

/// Test type 4 of `testdriver.c`: the result as "1" or "0".
fn xss_output(input: &[u8]) -> Vec<u8> {
    if is_xss(input) {
        b"1".to_vec()
    } else {
        b"0".to_vec()
    }
}

/// `urlcharmap` from `reader.c`.
fn url_char(ch: u8) -> u32 {
    (ch as char).to_digit(16).unwrap_or(256)
}

/// `modp_url_decode` from `reader.c`.
fn url_decode(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        match s[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < s.len() => {
                let value = (url_char(s[i + 1]) << 4) | url_char(s[i + 2]);
                if let Ok(byte) = u8::try_from(value) {
                    out.push(byte);
                    i += 3;
                } else {
                    out.push(b'%');
                    i += 1;
                }
            }
            other => {
                out.push(other);
                i += 1;
            }
        }
    }
    out
}

/// `test_positive` from `reader.c` in XSS mode. Returns the number of
/// samples and the line numbers that were not detected.
fn run_samples(name: &str, data: &[u8]) -> (usize, Vec<usize>) {
    let mut total = 0;
    let mut missed = Vec::new();
    for (index, line) in lines(data).enumerate() {
        assert!(line.len() <= MAX_LINE, "{name}: line too long");
        let line = rtrim(line);
        if line.is_empty() || line.starts_with(b"#") {
            continue;
        }
        total += 1;
        if !is_xss(&url_decode(line)) {
            missed.push(index + 1);
        }
    }
    (total, missed)
}

fn lossy(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[test]
fn upstream_corpus() {
    let known: BTreeMap<&str, &[usize]> = KNOWN_MISSES.iter().copied().collect();
    let mut html5_cases = 0;
    let mut xss_cases = 0;
    let mut sample_files = 0;
    let mut samples = 0;
    let mut misses = 0;
    let mut failures = Vec::new();

    for (name, data) in fixtures() {
        if name.starts_with("test-html5-") || name.starts_with("test-xss-") {
            let case = parse_case(&name, &data);
            let actual = if name.starts_with("test-html5-") {
                html5_cases += 1;
                html5_output(&case.input)
            } else {
                xss_cases += 1;
                xss_output(&case.input)
            };
            let actual = rtrim(&actual);
            if actual != case.expected {
                failures.push(format!(
                    "{name}\n  input: {:?}\n  expected: {:?}\n  got: {:?}",
                    lossy(&case.input),
                    lossy(&case.expected),
                    lossy(actual),
                ));
            }
        } else if name.starts_with("xss-") {
            sample_files += 1;
            let (total, missed) = run_samples(&name, &data);
            assert!(total > 0, "{name}: no samples");
            samples += total;
            misses += missed.len();
            let expected = known.get(name.as_str()).copied().unwrap_or(&[]);
            if missed != expected {
                failures.push(format!(
                    "{name}: missed lines {missed:?}, upstream misses {expected:?}"
                ));
            }
        } else {
            failures.push(format!("{name}: unknown fixture type"));
        }
    }

    assert!(failures.is_empty(), "{}", failures.join("\n"));
    assert_eq!(html5_cases, HTML5_CASES, "test-html5 file count");
    assert_eq!(xss_cases, XSS_CASES, "test-xss file count");
    assert_eq!(sample_files, SAMPLE_FILES, "sample list count");
    assert!(
        misses <= UPSTREAM_MAX_MISSES,
        "{misses} of {samples} missed"
    );
    for (name, _) in KNOWN_MISSES {
        assert!(
            fixture_dir().join(name).is_file(),
            "{name}: listed in KNOWN_MISSES but missing"
        );
    }
}

/// Same case as upstream `src/test_stack_xss.c`: a long run of slashes must
/// not overflow the stack.
#[test]
fn deep_input_does_not_overflow_the_stack() {
    let input = vec![b'/'; 10_000_000 - 1];
    assert!(!is_xss(&input));
}

/// Every prefix and suffix of the samples must be handled without a panic.
#[test]
fn truncated_samples_do_not_panic() {
    let seeds: &[&[u8]] = &[
        b"<a href=\"ja&Tab;va&#x73;cript&#58;x\" onclick='x' style=`x`/>",
        b"<!DOCTYPE x><![CDATA[x]]><!--x-\0->--!><%x%><?import x>",
        b"x' onerror=x \"><svg/onload=x></script\0 x=y>&#x1000FF;&#1114112",
    ];
    for seed in seeds {
        for cut in 0..=seed.len() {
            let _ = is_xss(&seed[..cut]);
            let _ = is_xss(&seed[cut..]);
        }
    }
}

#[test]
fn exact_names_differ_from_upstream_only_on_longer_names() {
    use arkgate_engine::xss::{Names, is_xss, is_xss_with};
    // Both comparisons agree on the listed names themselves.
    for input in [
        "<a onclick=x>",
        "<a xmlns=x>",
        "<a xlink=x>",
        "<svg/onload=1>",
        "<a href=javascript:1>",
    ] {
        assert!(is_xss(input.as_bytes()), "{input}");
        assert!(is_xss_with(input.as_bytes(), Names::Exact), "{input}");
    }
    // A longer name is only dangerous under the upstream prefix comparison.
    for input in ["<a xmlns:xi=x>", "<a xlink:type=x>", "<a onclickety=x>"] {
        assert!(is_xss(input.as_bytes()), "{input}");
        assert!(!is_xss_with(input.as_bytes(), Names::Exact), "{input}");
    }
    assert!(!is_xss_with(b"plain text", Names::Exact));
}

#[test]
fn nothing_without_an_angle_bracket_or_equals_sign_is_reported() {
    use arkgate_engine::xss::{Names, REQUIRED, is_xss, is_xss_with};
    // Pieces that the detector looks for, joined in many orders by a small
    // deterministic generator. None of them holds a required byte.
    let pieces: [&[u8]; 24] = [
        b"onerror",
        b"onload",
        b"javascript:",
        b"data:",
        b"style",
        b"xmlns",
        b"xlink:href",
        b"script",
        b"iframe",
        b"svg",
        b"!doctype",
        b"!--",
        b"--",
        b"alert(1)",
        b"\"",
        b"'",
        b"`",
        b" ",
        b">",
        b"/",
        b"\t",
        b"\0",
        b"&#x3c;",
        b"&lt;",
    ];
    assert!(
        pieces
            .iter()
            .all(|p| !p.iter().any(|b| REQUIRED.contains(b)))
    );
    let mut state = 0x2545_f491_4f6c_dd1du64;
    let mut next = move |limit: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state % limit as u64) as usize
    };
    for _ in 0..60_000 {
        let mut input = Vec::new();
        for _ in 0..1 + next(8) {
            input.extend_from_slice(pieces[next(pieces.len())]);
        }
        assert!(!is_xss(&input), "{:?}", String::from_utf8_lossy(&input));
        assert!(!is_xss_with(&input, Names::Exact));
    }
    // With a required byte the same pieces are reported.
    assert!(is_xss(b"\" onerror=alert(1)"));
    assert!(is_xss(b"<script"));
}
