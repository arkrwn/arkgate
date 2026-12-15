use arkgate_engine::crs::{Direction, Program};
use std::process::Command;

#[test]
fn translates_only_complete_supported_rules() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("rules.conf");
    let rule = r#"SecRule REQUEST_HEADERS:X-Case "@rx ^example$" \
    "id:101,phase:1,block,t:none,msg:'sample, case',tag:'paranoia-level/1',severity:'CRITICAL',setvar:'tx.inbound_anomaly_score_pl1=+%{tx.critical_anomaly_score}'""#;
    let rules = [
        rule.to_string(),
        rule.replace("101", "102")
            .replace("t:none", "t:none,t:lowercase"),
        rule.replace("101", "103").replace("@rx", "@detectXSS"),
        rule.replace("101", "104").replace("@rx ^example$", "@rx ("),
        rule.replace("101", "105").replace("level/1", "level/2"),
        rule.to_string(),
        rule.replace("101", "106").replace("block", "chain,block"),
        rule.replace("101", "107"),
        rule.replace("101", "108")
            .replace("REQUEST_HEADERS:X-Case", "RESPONSE_BODY")
            .replace("phase:1", "phase:4")
            .replace("inbound", "outbound"),
    ];
    std::fs::write(&path, rules.join("\n")).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_arkgate"))
        .arg("import-crs")
        .arg(path)
        .output()
        .unwrap();
    assert!(output.status.success());
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let entries = json["entries"].as_array().unwrap();
    assert_eq!(entries.len(), rules.len());
    assert_eq!(entries[1]["line"], 3);
    for entry in &entries[1..8] {
        assert_eq!(entry["outcome"]["status"], "skipped");
        assert!(entry["outcome"]["reason"].is_string());
    }
    let program: Program = serde_json::from_value(json["program"].clone()).unwrap();
    assert_eq!(program.rules.len(), 2);
    let engine = program.prepare().unwrap();
    assert!(
        engine
            .evaluate(
                Direction::Request { method: "GET" },
                &[("x-case".into(), "example".into())],
                None
            )
            .blocked
    );
    assert!(
        engine
            .evaluate(Direction::Response, &[], Some("example"))
            .blocked
    );
}
