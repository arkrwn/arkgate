//! Runs the SQLi test corpus of libinjection v4.0.3 against the Rust port.
//!
//! The files in `tests/libinjection/sqli/` are copied unchanged from the
//! upstream `tests/` directory. Each file is checked the way upstream
//! `src/testdriver.c` does it: the file name selects the mode, and the
//! output must equal the `--EXPECTED--` section after trailing white space
//! is removed from both.

use std::fs;
use std::path::PathBuf;

use arkgate_engine::sqli::{FLAG_QUOTE_NONE, FLAG_SQL_ANSI, State, Token, detect};

/// Number of upstream files per mode. A missing file fails the test.
const EXPECTED_TOKENS_FILES: usize = 249;
const EXPECTED_FOLDING_FILES: usize = 119;
const EXPECTED_SQLI_FILES: usize = 53;

/// Corpus files that are known to fail, with the reason. Empty: all pass.
const KNOWN_FAILURES: &[(&str, &str)] = &[];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Tokens,
    Folding,
    Sqli,
}

struct Case {
    input: Vec<u8>,
    expected: Vec<u8>,
}

/// `modp_rtrim` in testdriver.c.
fn rtrim(mut bytes: Vec<u8>) -> Vec<u8> {
    while matches!(bytes.last(), Some(b' ' | b'\n' | b'\t' | b'\r')) {
        bytes.pop();
    }
    bytes
}

/// The C driver keeps each section in a C string, so a NUL byte ends it.
fn c_string(mut bytes: Vec<u8>) -> Vec<u8> {
    if let Some(end) = bytes.iter().position(|&b| b == 0) {
        bytes.truncate(end);
    }
    bytes
}

/// Splits a test file into its sections like `read_file` in testdriver.c.
fn parse_case(data: &[u8]) -> Option<Case> {
    let mut sections: [Vec<u8>; 3] = [Vec::new(), Vec::new(), Vec::new()];
    let mut count = 0;
    for line in data.split_inclusive(|&b| b == b'\n') {
        if count == 0 && line == b"--TEST--\n" {
            count = 1;
        } else if count == 1 && line == b"--INPUT--\n" {
            count = 2;
        } else if count == 2 && line == b"--EXPECTED--\n" {
            count = 3;
        } else if count == 0 {
            return None;
        } else {
            sections[count - 1].extend_from_slice(line);
        }
    }
    if count != 3 {
        return None;
    }
    let [_, input, expected] = sections;
    Some(Case {
        input: rtrim(c_string(input)),
        expected: rtrim(c_string(expected)),
    })
}

/// `print_token` in testdriver.c.
fn print_token(out: &mut Vec<u8>, token: &Token) {
    out.push(token.kind);
    out.push(b' ');
    match token.kind {
        b's' => print_string(out, token),
        b'v' => {
            if token.count >= 1 {
                out.push(b'@');
            }
            if token.count == 2 {
                out.push(b'@');
            }
            print_string(out, token);
        }
        _ => out.extend_from_slice(token.value()),
    }
    out.push(b'\n');
}

/// `print_string` in testdriver.c.
fn print_string(out: &mut Vec<u8>, token: &Token) {
    if token.str_open != 0 {
        out.push(token.str_open);
    }
    out.extend_from_slice(token.value());
    if token.str_close != 0 {
        out.push(token.str_close);
    }
}

fn run_case(mode: Mode, input: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    match mode {
        Mode::Tokens => {
            let mut state = State::new(input, FLAG_QUOTE_NONE | FLAG_SQL_ANSI);
            while state.tokenize() {
                print_token(&mut out, state.current());
            }
        }
        Mode::Folding => {
            let mut state = State::new(input, FLAG_QUOTE_NONE | FLAG_SQL_ANSI);
            let count = state.fold();
            for i in 0..count {
                let token = state.token(i).expect("fold returns at most six tokens");
                print_token(&mut out, token);
            }
        }
        Mode::Sqli => {
            if let Some(fingerprint) = detect(input) {
                out.extend_from_slice(fingerprint.as_bytes());
            }
        }
    }
    // The C driver formats with `%s`, which stops at a NUL byte.
    rtrim(c_string(out))
}

fn mode_of(name: &str) -> Option<Mode> {
    if name.starts_with("test-tokens-") {
        Some(Mode::Tokens)
    } else if name.starts_with("test-folding-") {
        Some(Mode::Folding)
    } else if name.starts_with("test-sqli-") {
        Some(Mode::Sqli)
    } else {
        None
    }
}

#[test]
fn libinjection_sqli_corpus() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/libinjection/sqli");
    let mut names: Vec<String> = fs::read_dir(&dir)
        .expect("corpus directory exists")
        .map(|entry| {
            entry
                .expect("readable entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    names.sort();

    // Files seen and files passed, per mode: tokens, folding, sqli.
    let mut seen = [0usize; 3];
    let mut passed = [0usize; 3];
    let mut failures = Vec::new();
    let mut stale = Vec::new();

    for name in &names {
        let Some(mode) = mode_of(name) else {
            failures.push(format!("{name}: unknown test type"));
            continue;
        };
        let slot = mode as usize;
        seen[slot] += 1;

        let data = fs::read(dir.join(name)).expect("readable corpus file");
        let Some(case) = parse_case(&data) else {
            failures.push(format!("{name}: malformed test file"));
            continue;
        };
        let actual = run_case(mode, &case.input);
        let known = KNOWN_FAILURES.iter().any(|(file, _)| file == name);

        if actual == case.expected {
            passed[slot] += 1;
            if known {
                stale.push(name.clone());
            }
        } else if !known {
            failures.push(format!(
                "{name}\n  input:    {}\n  expected: {}\n  got:      {}",
                case.input.escape_ascii(),
                case.expected.escape_ascii(),
                actual.escape_ascii(),
            ));
        }
    }

    println!(
        "tokens {}/{}, folding {}/{}, sqli {}/{}",
        passed[0], seen[0], passed[1], seen[1], passed[2], seen[2]
    );

    assert!(
        failures.is_empty(),
        "{} corpus failures:\n{}",
        failures.len(),
        failures.join("\n")
    );
    assert!(
        stale.is_empty(),
        "listed as known failures but pass: {stale:?}"
    );
    assert_eq!(seen[0], EXPECTED_TOKENS_FILES, "tokens corpus files");
    assert_eq!(seen[1], EXPECTED_FOLDING_FILES, "folding corpus files");
    assert_eq!(seen[2], EXPECTED_SQLI_FILES, "sqli corpus files");
}
