use std::process::Command;

fn binary() -> Command {
    Command::new(env!("CARGO_BIN_EXE_arkgate"))
}

#[test]
fn serve_requires_a_process_file_and_known_role() {
    for args in [
        vec!["serve"],
        vec!["serve", "--role", "admin", "missing.kdl"],
        vec!["serve", "--role", "other", "unused.kdl"],
    ] {
        assert_eq!(binary().args(args).output().unwrap().status.code(), Some(2));
    }
    let help = binary().args(["serve", "--help"]).output().unwrap();
    assert!(help.status.success());
    assert!(String::from_utf8(help.stdout).unwrap().contains("--role"));
}

#[test]
fn startup_fails_without_a_valid_configuration_or_snapshot() {
    let d = tempfile::tempdir().unwrap();
    let path = d.path().join("arkgate.kdl");
    let valid = r#"policy "missing.kdl"
state "state"
metrics "127.0.0.1:9000"
listener bind="127.0.0.1:8080" mode="waf" fixed="app"
upstream name="app" address="192.0.2.1:80"
"#;
    for (text, code) in [("invalid SYNTHETIC_MARKER", 2), (valid, 1)] {
        std::fs::write(&path, text).unwrap();
        let out = binary()
            .args(["serve", "--role", "all"])
            .arg(&path)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(code));
        assert!(out.stdout.is_empty());
        assert!(
            !String::from_utf8(out.stderr)
                .unwrap()
                .contains("SYNTHETIC_MARKER")
        );
    }
}
