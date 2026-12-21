//! Runs `arkgate import-krakend` and feeds its files to the parts that
//! read them: the policy compiler and the reader of the process file.
use arkgate_config::Format;
use serde_json::Value;
use std::path::Path;
use std::process::{Command, Output};

const HEAD: &str = "policy \"policy.json\"\nstate \"state\"\nmetrics \"127.0.0.1:9090\"\nlistener bind=\"127.0.0.1:8080\" mode=\"waf+gateway\"\n";

/// Two endpoints that Arkgate expresses exactly and one with an allow list.
const SOURCE: &str = r#"{
  "version": 3,
  "output_encoding": "no-op",
  "host": ["http://10.20.0.5:8080"],
  "endpoints": [
    { "endpoint": "/v1/items", "input_headers": ["*"], "input_query_strings": ["*"],
      "backend": [{ "url_pattern": "/items", "encoding": "no-op" }] },
    { "endpoint": "/v1/items/{id}", "method": "DELETE", "input_headers": ["*"], "input_query_strings": ["*"],
      "backend": [{ "host": ["http://10.20.0.6:8080"], "url_pattern": "/items/{id}", "encoding": "no-op" }] },
    { "endpoint": "/me", "input_headers": ["Authorization"], "input_query_strings": ["*"],
      "backend": [{ "url_pattern": "/me", "encoding": "no-op" }] }
  ]
}"#;

fn arkgate(args: &[&str], paths: &[&Path]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_arkgate"));
    command.args(args).args(paths).output().unwrap()
}

fn import(dir: &Path, source: &[u8], flags: &[&str]) -> Output {
    let file = dir.join("krakend.json");
    std::fs::write(&file, source).unwrap();
    let mut args = vec!["import-krakend"];
    args.extend(flags);
    args.push("--out");
    arkgate(&args, &[&dir.join("out"), &file])
}

fn report(dir: &Path) -> Value {
    serde_json::from_slice(&std::fs::read(dir.join("out/report.json")).unwrap()).unwrap()
}

#[test]
fn the_files_are_read_by_the_compiler_and_the_process_file_reader() {
    let all = &["--allow-unsafe", "path-variable,header-allow-list"][..];
    let one = &["--allow-unsafe", "path-variable"][..];
    for (flags, code, routes) in [(&[][..], 1, 1), (one, 1, 2), (all, 0, 3)] {
        let dir = tempfile::tempdir().unwrap();
        let output = import(dir.path(), SOURCE.as_bytes(), flags);
        assert_eq!(output.status.code(), Some(code), "{output:?}");
        let report = report(dir.path());
        assert_eq!(report["format"], "arkgate-krakend-report");
        assert_eq!(report["summary"]["routes"], routes);
        assert_eq!(report["allow-unsafe"].as_array().unwrap().len(), routes - 1);
        // Each route says which kinds it used, and no other route does.
        let endpoints = report["endpoints"].as_array().unwrap();
        assert_eq!(endpoints[0]["allowed"], serde_json::json!([]));
        let used = |index: usize, kind: &str, written: bool| {
            let kinds = if written {
                serde_json::json!([kind])
            } else {
                serde_json::json!([])
            };
            assert_eq!(endpoints[index]["allowed"], kinds, "{flags:?}");
            assert_eq!(endpoints[index]["route"].is_string(), written, "{flags:?}");
        };
        used(1, "path-variable", routes >= 2);
        used(2, "header-allow-list", routes == 3);

        let policy = dir.path().join("out/policy.json");
        let check = arkgate(&["check"], &[&policy]);
        assert_eq!(check.status.code(), Some(0), "{check:?}");

        // The lines for the upstreams complete a process file, and that
        // file knows every upstream that a route of the policy names.
        let lines = std::fs::read_to_string(dir.path().join("out/upstreams.kdl")).unwrap();
        assert_eq!(lines.lines().count(), 2);
        let config = arkgate_proxy::config::Config::parse(Format::Kdl, &format!("{HEAD}{lines}"))
            .expect("the upstream lines are read");
        let text = std::fs::read_to_string(&policy).unwrap();
        let parsed = arkgate_config::formats::parse(Format::Json, &text).unwrap();
        assert_eq!(parsed.routes.len(), routes);
        let compiled = arkgate_policy::compile::compile(&parsed, dir.path()).unwrap();
        config
            .check_policy(&compiled, &[])
            .expect("every upstream of a route is declared");
    }
}

#[test]
fn the_output_is_the_same_bytes_every_time() {
    let read = |flags: &[&str]| {
        let dir = tempfile::tempdir().unwrap();
        import(dir.path(), SOURCE.as_bytes(), flags);
        ["policy.json", "upstreams.kdl", "report.json"]
            .map(|name| std::fs::read(dir.path().join("out").join(name)).unwrap())
    };
    assert_eq!(read(&[]), read(&[]));
    let flag = ["--allow-unsafe", "header-allow-list,path-variable"];
    assert_eq!(read(&flag), read(&flag));
    assert_eq!(
        read(&flag),
        read(&["--allow-unsafe", "path-variable,header-allow-list"])
    );
    assert_ne!(read(&[]), read(&flag));
}

#[test]
fn a_result_that_exists_is_never_replaced() {
    let dir = tempfile::tempdir().unwrap();
    assert_eq!(
        import(dir.path(), SOURCE.as_bytes(), &[]).status.code(),
        Some(1)
    );
    let before = std::fs::read(dir.path().join("out/policy.json")).unwrap();
    let again = import(
        dir.path(),
        SOURCE.as_bytes(),
        &["--allow-unsafe", "path-variable"],
    );
    assert_eq!(again.status.code(), Some(2));
    assert_eq!(
        std::fs::read(dir.path().join("out/policy.json")).unwrap(),
        before
    );

    // One file of an earlier run is enough, and the others are not written.
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join("out")).unwrap();
    std::fs::write(dir.path().join("out/report.json"), "mine").unwrap();
    assert_eq!(
        import(dir.path(), SOURCE.as_bytes(), &[]).status.code(),
        Some(2)
    );
    assert_eq!(
        std::fs::read(dir.path().join("out/report.json")).unwrap(),
        b"mine"
    );
    assert!(!dir.path().join("out/policy.json").exists());
}

#[test]
fn a_file_that_is_refused_writes_nothing_and_shows_none_of_its_text() {
    let limit = arkgate_policy::krakend::MAX_BYTES;
    let large = format!(
        "{{\"version\":3,\"hunter2secret\":\"{}\"}}",
        "a".repeat(limit)
    );
    let cases: [&[u8]; 6] = [
        large.as_bytes(),
        b"{\"version\":3,\"hunter2secret\":1,\"hunter2secret\":2}",
        b"{\"version\":2,\"name\":\"hunter2secret\"}",
        b"{\"version\":3,\"name\":\"hunter2secret\"",
        b"[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[\"hunter2secret\"]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]",
        b"\xff\xfehunter2secret",
    ];
    for source in cases {
        let dir = tempfile::tempdir().unwrap();
        let output = import(dir.path(), source, &["--allow-unsafe", "path-variable"]);
        assert_eq!(output.status.code(), Some(2));
        assert!(!dir.path().join("out").exists());
        let said = String::from_utf8_lossy(&output.stderr);
        assert!(
            said.starts_with("error: ") && !said.contains("hunter2secret"),
            "{said}"
        );
        assert!(output.stdout.is_empty());
    }
    let dir = tempfile::tempdir().unwrap();
    let missing = arkgate(
        &["import-krakend", "--out"],
        &[&dir.path().join("out"), &dir.path().join("no.json")],
    );
    assert_eq!(missing.status.code(), Some(2));
    assert!(!dir.path().join("out").exists());
}

#[test]
fn the_flag_alone_is_refused_and_names_the_kinds_of_the_file() {
    // `--out` follows the flag here, so the flag has no value.
    let dir = tempfile::tempdir().unwrap();
    let output = import(dir.path(), SOURCE.as_bytes(), &["--allow-unsafe"]);
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert!(!dir.path().join("out").exists());
    let said = String::from_utf8_lossy(&output.stderr);
    assert!(
        said.contains("This file has: header-allow-list,path-variable\n"),
        "{said}"
    );

    // A file with nothing unsafe is told so, and is not written either.
    let plain = SOURCE
        .replace("[\"Authorization\"]", "[\"*\"]")
        .replace("/{id}", "");
    let output = import(dir.path(), plain.as_bytes(), &["--allow-unsafe"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("This file has: none"));

    // A word that is no kind is refused with the list of kinds.
    for kinds in [
        "all",
        "path-variable,everything",
        "unsafe",
        "path-variable,",
    ] {
        let output = import(dir.path(), SOURCE.as_bytes(), &["--allow-unsafe", kinds]);
        assert_eq!(output.status.code(), Some(2), "{kinds}");
        let said = String::from_utf8_lossy(&output.stderr);
        assert!(
            said.contains("kinds from this list: answer-not-rewritten,"),
            "{said}"
        );
        assert!(!dir.path().join("out").exists());
    }
}

#[test]
fn tls_templates_parse_after_the_operator_completes_them() {
    let source = r#"{
  "version": 3,
  "client_tls": { "ca_certs": ["ca.pem"] },
  "endpoints": [
    { "endpoint": "/plain", "output_encoding": "no-op", "input_headers": ["*"],
      "input_query_strings": ["*"],
      "backend": [{ "host": ["http://10.20.0.5:8080"], "url_pattern": "/plain", "encoding": "no-op" }] },
    { "endpoint": "/named", "output_encoding": "no-op", "input_headers": ["*"],
      "input_query_strings": ["*"],
      "backend": [{ "host": ["https://api.example.com:8443"], "url_pattern": "/named", "encoding": "no-op" }] },
    { "endpoint": "/ip", "output_encoding": "no-op", "input_headers": ["*"],
      "input_query_strings": ["*"],
      "backend": [{ "host": ["https://10.20.0.9:8443"], "url_pattern": "/ip", "encoding": "no-op" }] }
  ]
}"#;
    let dir = tempfile::tempdir().unwrap();
    let output = import(dir.path(), source.as_bytes(), &[]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let lines = std::fs::read_to_string(dir.path().join("out/upstreams.kdl")).unwrap();
    let wanted = [
        "upstream name=\"kd-u0\" address=\"10.20.0.5:8080\"\n",
        "// upstream name=\"kd-u1\" address=\"<address>:8443\" { tls { server-name \"api.example.com\"; ca \"ca.pem\" } }\n",
        "// upstream name=\"kd-u2\" address=\"10.20.0.9:8443\" { tls { server-name \"<server-name>\"; ca \"ca.pem\" } }\n",
    ]
    .concat();
    assert_eq!(lines, wanted);
    // The process file reader accepts the active line and the comments.
    let config = arkgate_proxy::config::Config::parse(Format::Kdl, &format!("{HEAD}{lines}"))
        .expect("the upstream lines are read");
    let policy = dir.path().join("out/policy.json");
    let text = std::fs::read_to_string(&policy).unwrap();
    let parsed = arkgate_config::formats::parse(Format::Json, &text).unwrap();
    let compiled = arkgate_policy::compile::compile(&parsed, dir.path()).unwrap();
    config
        .check_policy(&compiled, &[])
        .expect("every upstream of a route is declared");
    // The exact tls blocks parse once the operator fills the placeholders.
    for (template, replacement, value) in [
        ("kd-u1", "<address>:8443", "10.20.0.11:8443"),
        ("kd-u2", "<server-name>", "secure.internal"),
    ] {
        let line = lines
            .lines()
            .find(|line| line.contains(&format!("name=\"{template}\"")))
            .unwrap();
        let completed = line
            .strip_prefix("// ")
            .unwrap()
            .replace(replacement, value);
        arkgate_proxy::config::Config::parse(Format::Kdl, &format!("{HEAD}{completed}\n"))
            .expect("the completed tls block is a valid upstream");
    }
}
