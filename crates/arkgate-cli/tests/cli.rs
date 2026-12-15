//! Integration tests that run the `arkgate` binary against fixture files.

use std::path::PathBuf;
use std::process::{Command, Output};

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

fn arkgate(command: &str, file: &str) -> Output {
    Command::new(env!("CARGO_BIN_EXE_arkgate"))
        .arg(command)
        .arg(fixture(file))
        .output()
        .expect("the arkgate binary runs")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// Extracts the hash printed by `check` as `ok: <file> (<hash>)`.
fn hash_of(file: &str) -> String {
    let output = arkgate("check", file);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let text = stdout(&output);
    let start = text.rfind('(').expect("hash is printed") + 1;
    let end = text.rfind(')').expect("hash is printed");
    text[start..end].to_string()
}

#[test]
fn check_accepts_a_valid_policy_in_every_format() {
    for file in ["valid.kdl", "valid.json", "valid.toml"] {
        let output = arkgate("check", file);
        assert_eq!(output.status.code(), Some(0), "{file}: {}", stderr(&output));
        assert!(stdout(&output).starts_with("ok: "), "{file}");
        assert!(stderr(&output).is_empty(), "{file}");
    }
}

#[test]
fn the_same_policy_has_the_same_hash_in_every_format() {
    let kdl = hash_of("valid.kdl");
    assert_eq!(kdl.len(), 64);
    assert_eq!(kdl, hash_of("valid.json"));
    assert_eq!(kdl, hash_of("valid.toml"));
}

#[test]
fn check_reports_every_problem_with_its_location() {
    let output = arkgate("check", "invalid.kdl");
    assert_eq!(output.status.code(), Some(1));
    assert!(stdout(&output).is_empty());
    let errors = stderr(&output);
    assert!(
        errors.contains("rules[admin].action.reason: invalid reason code"),
        "{errors}"
    );
    assert!(
        errors.contains("rules[admin].action: status 200"),
        "{errors}"
    );
    assert!(
        errors.contains("rules[admin].when.all[1].ip: invalid network"),
        "{errors}"
    );
    assert!(errors.contains("3 problem(s)"), "{errors}");
}

#[test]
fn check_reports_line_and_column_for_a_parse_error() {
    let output = arkgate("check", "syntax-error.kdl");
    assert_eq!(output.status.code(), Some(1));
    let errors = stderr(&output);
    assert!(
        errors.contains("syntax-error.kdl:5:9: unknown condition"),
        "{errors}"
    );
}

#[test]
fn test_runs_embedded_tests() {
    let output = arkgate("test", "valid.kdl");
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert_eq!(stdout(&output).trim(), "ok: 2 test(s) passed");
}

#[test]
fn test_fails_when_an_embedded_test_fails() {
    let output = arkgate("test", "failing-test.kdl");
    assert_eq!(output.status.code(), Some(1));
    assert!(stdout(&output).is_empty());
    let errors = stderr(&output);
    assert!(
        errors.contains("tests[admin should be allowed]: expected allow, got block (ADMIN)"),
        "{errors}"
    );
    assert!(errors.contains("1 embedded test(s) failed"), "{errors}");
}

#[test]
fn check_does_not_run_embedded_tests() {
    let output = arkgate("check", "failing-test.kdl");
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
}

#[test]
fn test_rejects_an_invalid_policy_before_running_tests() {
    let output = arkgate("test", "invalid.kdl");
    assert_eq!(output.status.code(), Some(1));
    assert!(stderr(&output).contains("policy is invalid"));
}

#[test]
fn explain_prints_the_compiled_policy_and_its_hash() {
    let output = arkgate("explain", "valid.toml");
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let value: serde_json::Value =
        serde_json::from_str(&stdout(&output)).expect("explain prints JSON");
    assert_eq!(value["hash"], hash_of("valid.kdl"));
    assert_eq!(value["policy"]["schema_version"], 1);
    assert_eq!(value["policy"]["rules"][0]["id"], "admin");
    assert_eq!(value["policy"]["rules"][0]["reason"], "ADMIN");
    assert_eq!(value["policy"]["rules"][0]["action"]["status"], 403);
}

#[test]
fn unsupported_extension_is_a_usage_error() {
    let output = arkgate("check", "policy.yaml");
    assert_eq!(output.status.code(), Some(2));
    assert!(stderr(&output).contains("unsupported file extension"));
}

#[test]
fn missing_file_is_a_usage_error() {
    let output = arkgate("check", "does-not-exist.kdl");
    assert_eq!(output.status.code(), Some(2));
    assert!(stderr(&output).contains("does-not-exist.kdl"));
}

#[test]
fn unknown_command_is_a_usage_error() {
    let output = Command::new(env!("CARGO_BIN_EXE_arkgate"))
        .arg("frobnicate")
        .output()
        .expect("the arkgate binary runs");
    assert_eq!(output.status.code(), Some(2));
}
