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

/// The hash of every example and of every valid corpus file, as computed
/// before the `behavior` block existed. A policy without the block must
/// compile to the same bytes for ever: its hash is what a snapshot signs.
const PINNED: [(&str, &str); 22] = [
    (
        "admin-geo-ua.json",
        "2f7903340117d6b6cea060c426e2fdbfee093b2d47aff309af095aaa1f7202a6",
    ),
    (
        "admin-geo-ua.kdl",
        "2f7903340117d6b6cea060c426e2fdbfee093b2d47aff309af095aaa1f7202a6",
    ),
    (
        "admin-geo-ua.toml",
        "2f7903340117d6b6cea060c426e2fdbfee093b2d47aff309af095aaa1f7202a6",
    ),
    (
        "auth-login.json",
        "0069c891fc07707defc68b8eb9c8c2256814be01c7ae8e625e86d79c0c02e1a2",
    ),
    (
        "auth-login.kdl",
        "0069c891fc07707defc68b8eb9c8c2256814be01c7ae8e625e86d79c0c02e1a2",
    ),
    (
        "auth-login.toml",
        "0069c891fc07707defc68b8eb9c8c2256814be01c7ae8e625e86d79c0c02e1a2",
    ),
    (
        "search.json",
        "b239bf22830ebc9549c50f76b4d3e095559f44d6232adf19b6b958254a3c919b",
    ),
    (
        "search.kdl",
        "b239bf22830ebc9549c50f76b4d3e095559f44d6232adf19b6b958254a3c919b",
    ),
    (
        "search.toml",
        "b239bf22830ebc9549c50f76b4d3e095559f44d6232adf19b6b958254a3c919b",
    ),
    (
        "all-conditions.kdl",
        "02e136f95bc660c51761cf6bd83e4cec08c5815e6195dbeaf06a7721a06228a9",
    ),
    (
        "body-pass-policies.kdl",
        "a8e12d1b9718db63077cbd122ad6116996dcc0590849bda55cfaedef0f760786",
    ),
    (
        "comments-and-spacing.kdl",
        "fe06262da7231f2051091e0e812c635141ee565e2f912e1024c9428c37ba0d26",
    ),
    (
        "divert-default-strip.json",
        "f9c3c76d08d0dd5178f19b8f124ab9387b01ea40d8afa982d2ffc64c7518ad30",
    ),
    (
        "exception.toml",
        "16506bd7e66774b9a41b49e97127af9aaa5a36a7c620c3bb42a8295b21563beb",
    ),
    (
        "minimal.json",
        "ff18089269326d8c8c9a55bc36eb53afe0819f0a68bf51e9996be755c5eb6dc7",
    ),
    (
        "minimal.kdl",
        "ff18089269326d8c8c9a55bc36eb53afe0819f0a68bf51e9996be755c5eb6dc7",
    ),
    (
        "minimal.toml",
        "ff18089269326d8c8c9a55bc36eb53afe0819f0a68bf51e9996be755c5eb6dc7",
    ),
    (
        "rate-limit-all-keys.kdl",
        "f64d894b31d43aaf98c7940c3c4c172b60c5483f0875ab220d4003f438b856de",
    ),
    (
        "route-any-path-and-methods.kdl",
        "eec60f0dd6b1de01ac550e51c9e57c529d5a6abee6976463cacf5f494f08d06b",
    ),
    (
        "route-without-body.kdl",
        "f73e268d7f42f9f95566e724d0733d8e090e2ef3e0e14b4b9bd03b34f586c4b9",
    ),
    (
        "slashdash-disables-a-node.kdl",
        "ff18089269326d8c8c9a55bc36eb53afe0819f0a68bf51e9996be755c5eb6dc7",
    ),
    (
        "trust-forwarded-for.kdl",
        "bcc6aeae3c0c604bd69e18978d43a6b8333f82324fd87871b1b56c2f579eddd0",
    ),
];

#[test]
fn a_policy_without_a_behavior_block_keeps_its_hash() {
    let mut files = files_in(&repository().join("examples"));
    files.extend(files_in(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/corpus/valid"),
    ));
    let mut pinned = 0;
    for path in files {
        let name = path.file_name().and_then(|name| name.to_str()).unwrap();
        let Some((_, hash)) = PINNED.iter().find(|(file, _)| *file == name) else {
            continue;
        };
        let (policy, compiled) = load(&path).unwrap();
        assert!(policy.behavior.is_none() && compiled.behavior.is_none());
        assert_eq!(&policy_hash(&compiled).unwrap(), hash, "{name}");
        assert!(
            !serde_json::to_string(&compiled)
                .unwrap()
                .contains("behavior")
        );
        pinned += 1;
    }
    assert_eq!(pinned, PINNED.len(), "a pinned file is gone");
}
