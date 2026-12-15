//! Tests for the example policies and the golden corpus.
//!
//! The examples in `examples/` must compile to the same hash in every format
//! and pass their embedded tests. Every file in `tests/corpus/valid` must
//! compile. Every file in `tests/corpus/invalid` must fail with a message
//! that contains the text in its `.expect` file.

use std::path::{Path, PathBuf};

use arkgate_config::model::Policy;
use arkgate_config::{ConfigError, Format, formats};
use arkgate_engine::CompiledPolicy;
use arkgate_policy::PolicyError;
use arkgate_policy::compile::compile;
use arkgate_policy::hash::policy_hash;
use arkgate_policy::selftest;

/// A fixed time before any exception in the examples expires.
const NOW: u64 = 1_800_000_000;

const EXAMPLES: [&str; 3] = ["auth-login", "admin-geo-ua", "search"];
const EXTENSIONS: [&str; 3] = ["kdl", "json", "toml"];

fn repository() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("the repository root exists")
}

/// Parses and compiles a file. Returns every problem as one string on failure.
fn load(path: &Path) -> Result<(Policy, CompiledPolicy), String> {
    let extension = path.extension().and_then(|e| e.to_str()).unwrap_or("");
    let format = Format::from_extension(extension).map_err(|error| error.to_string())?;
    let input = std::fs::read_to_string(path).map_err(|error| error.to_string())?;
    let policy = formats::parse(format, &input).map_err(|error| match error {
        ConfigError::Invalid {
            message,
            line: Some(line),
            ..
        } => format!("line {line}: {message}"),
        other => other.to_string(),
    })?;
    let base_dir = path.parent().expect("the file has a parent directory");
    match compile(&policy, base_dir) {
        Ok(compiled) => Ok((policy, compiled)),
        Err(PolicyError::Invalid(diagnostics)) => Err(diagnostics
            .iter()
            .map(|d| format!("{}: {}", d.location, d.message))
            .collect::<Vec<_>>()
            .join("\n")),
        Err(other) => Err(other.to_string()),
    }
}

fn files_in(directory: &Path) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = std::fs::read_dir(directory)
        .unwrap_or_else(|error| panic!("cannot read {}: {error}", directory.display()))
        .map(|entry| entry.expect("directory entry is readable").path())
        .filter(|path| {
            path.extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| EXTENSIONS.contains(&e))
        })
        .collect();
    files.sort();
    files
}

#[test]
fn every_example_exists_in_every_format() {
    let examples = repository().join("examples");
    for name in EXAMPLES {
        for extension in EXTENSIONS {
            let path = examples.join(format!("{name}.{extension}"));
            assert!(path.is_file(), "{} is missing", path.display());
        }
    }
    assert_eq!(
        files_in(&examples).len(),
        EXAMPLES.len() * EXTENSIONS.len(),
        "an example file is not covered by this test"
    );
}

#[test]
fn every_format_of_an_example_compiles_to_the_same_hash() {
    let examples = repository().join("examples");
    let mut hashes = Vec::new();
    for name in EXAMPLES {
        let per_format: Vec<String> = EXTENSIONS
            .iter()
            .map(|extension| {
                let path = examples.join(format!("{name}.{extension}"));
                let (_, compiled) =
                    load(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()));
                policy_hash(&compiled).unwrap()
            })
            .collect();
        assert_eq!(per_format[0], per_format[1], "{name}: kdl and json differ");
        assert_eq!(per_format[0], per_format[2], "{name}: kdl and toml differ");
        hashes.push(per_format[0].clone());
    }
    hashes.sort();
    hashes.dedup();
    assert_eq!(hashes.len(), EXAMPLES.len(), "two examples share a hash");
}

#[test]
fn every_format_of_an_example_holds_the_same_model() {
    let examples = repository().join("examples");
    for name in EXAMPLES {
        let models: Vec<Policy> = EXTENSIONS
            .iter()
            .map(|extension| {
                load(&examples.join(format!("{name}.{extension}")))
                    .unwrap()
                    .0
            })
            .collect();
        assert_eq!(models[0], models[1], "{name}: kdl and json differ");
        assert_eq!(models[0], models[2], "{name}: kdl and toml differ");
    }
}

#[test]
fn every_example_passes_its_embedded_tests() {
    let examples = repository().join("examples");
    for name in EXAMPLES {
        for extension in EXTENSIONS {
            let path = examples.join(format!("{name}.{extension}"));
            let (policy, compiled) = load(&path).unwrap();
            assert!(
                !policy.tests.is_empty(),
                "{} has no embedded tests",
                path.display()
            );
            if let Err(error) = selftest::run(&compiled, &policy.tests, NOW) {
                panic!("{}: {error:?}", path.display());
            }
        }
    }
}

#[test]
fn valid_corpus_compiles() {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/corpus/valid");
    let files = files_in(&directory);
    assert!(files.len() >= 10, "found only {} valid files", files.len());
    for path in files {
        if let Err(error) = load(&path) {
            panic!("{} should be valid:\n{error}", path.display());
        }
    }
}

#[test]
fn invalid_corpus_is_rejected_with_the_expected_message() {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/corpus/invalid");
    let files = files_in(&directory);
    assert!(
        files.len() >= 10,
        "found only {} invalid files",
        files.len()
    );
    for path in files {
        let mut expect_path = path.clone().into_os_string();
        expect_path.push(".expect");
        let expected = std::fs::read_to_string(&expect_path)
            .unwrap_or_else(|_| panic!("{} has no .expect file", path.display()));
        let expected = expected.trim();
        assert!(
            !expected.is_empty(),
            "{} has an empty .expect file",
            path.display()
        );
        match load(&path) {
            Ok(_) => panic!("{} should be invalid", path.display()),
            Err(message) => assert!(
                message.contains(expected),
                "{}\nexpected a message containing: {expected}\nactual message:\n{message}",
                path.display()
            ),
        }
    }
}
