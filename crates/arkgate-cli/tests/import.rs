//! Runs `arkgate import-crs` on local rule files and evaluates the result.
use arkgate_engine::crs::{Program, Transaction};
use arkgate_engine::xml::Limits;
use serde_json::Value;
use std::path::Path;
use std::process::Command;

const SCORE: &str = "setvar:'tx.inbound_anomaly_score_pl1=+%{tx.critical_anomaly_score}'";

/// A scoring rule in the layout that CRS uses, with continuation lines.
fn rule(id: u32, variables: &str, operator: &str, extra: &str) -> String {
    format!(
        "SecRule {variables} \"{operator}\" \\\n    \"id:{id},\\\n    phase:2,\\\n    block,\\\n    \
         capture,\\\n    t:none,{extra}\\\n    msg:'sample, case',\\\n    tag:'attack-xss',\\\n    \
         tag:'paranoia-level/1',\\\n    severity:'CRITICAL',\\\n    {SCORE}\""
    )
}

fn import(dir: &Path, rules: &[String], flags: &[&str]) -> Value {
    let path = dir.join("rules.conf");
    std::fs::write(&path, rules.join("\n\n")).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_arkgate"))
        .arg("import-crs")
        .args(flags)
        .arg(path)
        .output()
        .unwrap();
    assert!(output.status.success());
    serde_json::from_slice(&output.stdout).unwrap()
}

fn outcome(report: &Value, id: u32) -> String {
    let entry = report["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["id"] == id)
        .unwrap_or_else(|| panic!("no entry for {id}"));
    let outcome = &entry["outcome"];
    [&outcome["reason"], &outcome["effect"], &outcome["status"]]
        .into_iter()
        .find_map(Value::as_str)
        .unwrap()
        .to_string()
}

fn matched(report: &Value, uri: &str, headers: &[(&str, &str)], body: Option<&str>) -> Vec<u64> {
    let program: Program = serde_json::from_value(report["program"].clone()).unwrap();
    let headers: Vec<_> = headers
        .iter()
        .map(|(name, value)| (name.to_string(), value.as_bytes().to_vec()))
        .collect();
    let tx = Transaction::request(
        "POST",
        uri.as_bytes(),
        "HTTP/1.1",
        &headers,
        body.map(str::as_bytes),
        Limits::default(),
    );
    let score = program.prepare().unwrap().evaluate(&tx);
    score.matched.iter().map(|id| u64::from(id.get())).collect()
}

#[test]
fn mixed_targets_transformations_phrases_and_chains() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("words.data"),
        "# comment\n\nEvil.Thing\n/etc/passwd\n",
    )
    .unwrap();
    let targets = "REQUEST_COOKIES|!REQUEST_COOKIES:/__utm/|ARGS_NAMES|ARGS|XML:/*|XML://@*";
    let mut chained = rule(104, "REQUEST_METHOD", "@streq POST", "").replace(SCORE, "chain");
    chained.push_str(&format!(
        "\n    SecRule &REQUEST_HEADERS:X-Token \"@eq 0\" \\\n        \"t:none,\\\n        {SCORE}\""
    ));
    let rules = [
        rule(
            101,
            targets,
            r"@rx (?i)\<script[^\>]*\>",
            "t:urlDecodeUni,t:htmlEntityDecode,",
        ),
        rule(
            102,
            "ARGS|REQUEST_FILENAME",
            "@pmFromFile words.data",
            "t:lowercase,",
        ),
        rule(103, "REQUEST_HEADERS:User-Agent", r#"!@rx ^a\"b$"#, ""),
        chained,
    ];
    let report = import(dir.path(), &rules, &["--xml-attributes"]);
    assert_eq!(report["xml_attributes"], true);
    for id in [101, 102, 103, 104] {
        assert_eq!(outcome(&report, id), "translated", "{id}");
    }
    let entries = report["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 4);
    assert_eq!(entries[1]["line"], 13);

    let token = ("X-Token", "t");
    let hit = |uri: &str, headers: &[(&str, &str)], body| matched(&report, uri, headers, body);
    assert_eq!(hit("/?q=%26lt%3BSCRIPT%3E", &[token], None), [101]);
    assert_eq!(hit("/", &[token, ("Cookie", "a=<script>")], None), [101]);
    assert!(hit("/", &[token, ("Cookie", "__utma=<script>")], None).is_empty());
    let xml = ("Content-Type", "application/xml");
    assert_eq!(
        hit("/", &[token, xml], Some("<a b='&lt;script&gt;'/>")),
        [101]
    );
    assert_eq!(
        hit("/", &[token, xml], Some("<a>&lt;script&gt;</a>")),
        [101]
    );
    assert_eq!(hit("/x/ETC/PASSWD", &[token], None), [102]);
    assert_eq!(hit("/?a=evil.thing", &[token], None), [102]);
    assert_eq!(hit("/", &[token, ("User-Agent", "other")], None), [103]);
    assert!(hit("/", &[token, ("User-Agent", "a\"b")], None).is_empty());
    assert_eq!(hit("/", &[], None), [104]);
}

#[test]
fn stock_default_drops_xml_attributes_from_attack_rules() {
    let dir = tempfile::tempdir().unwrap();
    let gate = "SecRule TX:crs_xml_attr_inspect \"@eq 0\" \\\n    \"id:90,phase:2,pass,nolog,\\\n    \
                ctl:ruleRemoveTargetByTag=attack-xss;XML://@*\"";
    let rules = [
        gate.to_string(),
        rule(101, "ARGS|XML:/*|XML://@*", "@contains bad", ""),
    ];
    let xml = [("Content-Type", "text/xml")];
    let attribute = Some("<a b='bad'/>");

    let stock = import(dir.path(), &rules, &[]);
    assert_eq!(stock["xml_attributes"], false);
    assert_eq!(outcome(&stock, 90), "resolved at import: always applies");
    assert!(matched(&stock, "/", &xml, attribute).is_empty());
    assert_eq!(matched(&stock, "/", &xml, Some("<a>bad</a>")), [101]);

    let opted_in = import(dir.path(), &rules, &["--xml-attributes"]);
    assert_eq!(outcome(&opted_in, 90), "resolved at import: never applies");
    assert_eq!(matched(&opted_in, "/", &xml, attribute), [101]);
}

#[test]
fn control_rules_become_conditions_of_the_rules_they_cover() {
    let dir = tempfile::tempdir().unwrap();
    let pass = |id: u32, condition: &str, action: &str| {
        format!("SecRule {condition} \\\n    \"id:{id},phase:2,pass,nolog,{action}\"")
    };
    let rules = [
        pass(
            10,
            "TX:DETECTION_PARANOIA_LEVEL \"@lt 1\"",
            "skipAfter:END-ALL",
        ),
        pass(
            11,
            "REQUEST_FILENAME \"!@validateByteRange 45-57,65-90,97-122\"",
            "ctl:ruleRemoveTargetByTag=attack-xss;REQUEST_FILENAME",
        ),
        pass(12, "REQBODY_PROCESSOR \"@streq JSON\"", "skip:1"),
        rule(101, "ARGS|REQUEST_FILENAME", "@contains cookie", ""),
        rule(102, "ARGS", "@contains cookie", ""),
        pass(13, "TX:unknown_setting \"@eq 1\"", "skipAfter:END-LOCAL"),
        rule(103, "ARGS", "@contains cookie", ""),
        "SecMarker \"END-LOCAL\"".to_string(),
        pass(
            14,
            "TX:DETECTION_PARANOIA_LEVEL \"@lt 2\"",
            "skipAfter:END-ALL",
        ),
        rule(104, "ARGS", "@contains cookie", ""),
        "SecMarker \"END-ALL\"".to_string(),
        rule(105, "ARGS", "@contains cookie", ""),
    ];
    let report = import(dir.path(), &rules, &[]);
    assert_eq!(outcome(&report, 10), "resolved at import: never applies");
    assert_eq!(
        outcome(&report, 11),
        "carried as a condition of the rules it covers"
    );
    assert_eq!(
        outcome(&report, 12),
        "carried as a condition of the rules it covers"
    );
    assert_eq!(
        outcome(&report, 13),
        "not translated: the rules it covers are skipped"
    );
    assert_eq!(
        outcome(&report, 103),
        "depends on untranslated control rule 13"
    );
    assert_eq!(outcome(&report, 14), "resolved at import: always applies");
    assert_eq!(outcome(&report, 104), "disabled by control rule 14");
    assert_eq!(outcome(&report, 105), "translated");

    let hit = |uri: &str, headers: &[(&str, &str)]| matched(&report, uri, headers, None);
    // A path of safe characters is not a target. One odd byte brings it back.
    assert!(hit("/cookie", &[]).is_empty());
    assert_eq!(hit("/cookie%3C", &[]), [101]);
    // The counted skip covers exactly one rule.
    let json = [("Content-Type", "application/json")];
    assert_eq!(hit("/?a=cookie", &[]), [101, 102, 105]);
    assert_eq!(hit("/?a=cookie", &json), [102, 105]);
}

/// Replaces the score action of a rule with `chain` and appends a final link.
fn chained(head: String, link: &str) -> String {
    format!(
        "{}\n    SecRule {link} \\\n        \"{SCORE}\"",
        head.replace(SCORE, "chain")
    )
}

#[test]
fn chains_read_matches_captures_setup_values_and_headers() {
    let dir = tempfile::tempdir().unwrap();
    let default = |id: u32, name: &str, value: &str| {
        format!(
            "SecRule &TX:{name} \"@eq 0\" \\\n    \"id:{id},phase:1,pass,nolog,\\\n    \
             setvar:'tx.{name}={value}'\""
        )
    };
    let media = rule(303, "REQUEST_HEADERS:Content-Type", r"@rx ^[^;\s]+", "")
        .replace("phase:2", "phase:1")
        .replace(
            SCORE,
            &format!("setvar:'tx.content_type=|%{{tx.0}}|',\\\n    {SCORE}"),
        );
    let json = "SecRule REQUEST_HEADERS:Content-Type \"@rx ^(application/[a-z.]+\\+json)$\" \\\n    \
                \"id:ID,phase:1,pass,capture,t:none,t:lowercase,nolog,\\\n    ctl:requestBodyProcessor=JSON,\\\n    \
                setvar:'tx.allowed_request_content_type=%{tx.allowed_request_content_type} |%{tx.1}|'\"";
    let rules = [
        default(1, "allowed_methods", "GET HEAD"),
        default(
            2,
            "allowed_request_content_type",
            "|text/plain| |application/json|",
        ),
        json.replace("ID", "901360"),
        json.replace("ID", "901370").replace("[a-z.]+", "[a-z]+"),
        rule(301, "REQUEST_METHOD", "!@within %{tx.allowed_methods}", ""),
        chained(
            rule(302, "ARGS", "@rx ^(?:eval|exec)", "t:lowercase,"),
            "MATCHED_VARS \"@pm ( )\"",
        ),
        chained(
            media,
            "TX:content_type \"!@within %{tx.allowed_request_content_type}\"",
        )
        .replace("\"setvar:'tx.inbound", "\"t:lowercase,setvar:'tx.inbound"),
        chained(
            rule(304, "REQUEST_HEADERS:Referer", "@rx ^https?://(.*?)/", ""),
            "TX:1 \"!@endsWith %{request_headers.host}\"",
        ),
        chained(
            rule(305, "REQUEST_HEADERS:X-Mode", "@streq raw", "").replace("phase:2", "phase:1"),
            "REQUEST_METHOD \"@streq POST\"",
        )
        .replace("\"setvar", "\"ctl:forceRequestBodyVariable=On,setvar"),
        rule(306, "REQUEST_BODY", "@contains secret", ""),
        rule(307, "ARGS", "@gt %{tx.unknown}", ""),
        chained(rule(308, "ARGS", "@rx (a)", ""), "TX:2 \"@lt %{tx.1}\""),
        chained(
            rule(309, "ARGS", "@rx a", "").replace("capture,", ""),
            "TX:1 \"@streq a\"",
        ),
        rule(310, "MATCHED_VARS", "@rx a", ""),
        chained(
            rule(311, "ARGS", r"@rx ^(\d+)-(\d+)$", ""),
            "TX:2 \"@lt %{tx.1}\"",
        ),
    ];
    let report = import(dir.path(), &rules, &[]);
    for id in [301, 302, 303, 304, 305, 306] {
        assert_eq!(outcome(&report, id), "translated", "{id}");
    }
    assert_eq!(outcome(&report, 307), "macro in operand");
    // A second capture compared with the first is carried since the CRS
    // import of rule 920190: both conditions stay and the number is read
    // from the capture at the time of the request.
    assert_eq!(outcome(&report, 308), "translated");
    assert_eq!(outcome(&report, 311), "translated");
    assert_eq!(outcome(&report, 309), "unsupported variable TX");
    assert_eq!(outcome(&report, 310), "unsupported variable MATCHED_VARS");

    let host = ("Host", "example.com");
    let hit = |uri: &str, headers: &[(&str, &str)], body| matched(&report, uri, headers, body);
    // The helper sends POST, which the default list does not allow.
    assert_eq!(hit("/", &[host], None), [301]);
    assert_eq!(hit("/?a=EXEC(1)&b=(", &[host], None), [301, 302]);
    assert_eq!(hit("/?a=exec&b=(", &[host], None), [301]);
    // The comparison of two captures reads numbers, not text.
    assert_eq!(hit("/?r=5-3", &[host], None), [301, 311]);
    assert_eq!(hit("/?r=10-9", &[host], None), [301, 311]);
    assert_eq!(hit("/?r=3-5", &[host], None), [301]);
    assert_eq!(hit("/?r=5-5", &[host], None), [301]);
    assert_eq!(hit("/?r=5-x", &[host], None), [301]);
    let typed = |value| [host, ("Content-Type", value)];
    // Rule 303 is in phase 1, so it runs before the phase 2 rules.
    assert_eq!(hit("/", &typed("text/html"), None), [303, 301]);
    assert_eq!(hit("/", &typed("Text/Plain; charset=utf-8"), None), [301]);
    // A media type that a built in rule adds for this request is allowed.
    assert_eq!(hit("/", &typed("application/problem+json"), None), [301]);
    let from = |referer| [host, ("Referer", referer)];
    assert_eq!(hit("/", &from("https://evil.test/x"), None), [301, 304]);
    assert_eq!(hit("/", &from("https://www.example.com/x"), None), [301]);
    // A parsed body has no raw form until a matching rule forces one.
    let json = ("Content-Type", "application/json");
    let body = Some(r#"{"k":"secret"}"#);
    assert_eq!(hit("/", &[host, json], body), [301]);
    assert_eq!(
        hit("/", &[host, json, ("X-Mode", "raw")], body),
        [305, 301, 306]
    );
}

#[test]
fn multipart_uploads_and_variables_filled_by_an_earlier_rule() {
    let dir = tempfile::tempdir().unwrap();
    let filler = "SecRule MULTIPART_PART_HEADERS \"@rx ^content-type\\s*:\\s*(.*)$\" \\\n    \
                  \"id:50,phase:2,pass,capture,t:none,t:lowercase,nolog,\\\n    \
                  setvar:'tx.part_types_%{tx.part_counter}=%{tx.1}',\\\n    \
                  setvar:'tx.part_counter=+1'\"";
    let rules = [
        filler.to_string(),
        rule(
            401,
            "FILES|REQUEST_HEADERS:X-Filename",
            r"@rx \.php$",
            "t:lowercase,",
        ),
        rule(402, "FILES_NAMES|ARGS", "@contains bad", ""),
        rule(403, "TX:/PART_TYPES_*/", "!@rx ^text/", ""),
        rule(404, "TX:/OTHER_*/", "@rx a", ""),
    ];
    let report = import(dir.path(), &rules, &[]);
    for id in [401, 402, 403] {
        assert_eq!(outcome(&report, id), "translated", "{id}");
    }
    assert_eq!(outcome(&report, 404), "unsupported variable TX");

    let part = |name: &str, file: Option<&str>, media: &str, data: &str| {
        let file = file.map_or(String::new(), |f| format!("; filename=\"{f}\""));
        format!(
            "--b\r\nContent-Disposition: form-data; name=\"{name}\"{file}\r\n\
             Content-Type: {media}\r\n\r\n{data}\r\n"
        )
    };
    let hit = |parts: &[String]| {
        let body = format!("{}--b--\r\n", parts.concat());
        let headers = [("Content-Type", "multipart/form-data; boundary=b")];
        matched(&report, "/", &headers, Some(&body))
    };
    assert!(hit(&[part("up", Some("notes.txt"), "text/plain", "x.php")]).is_empty());
    assert_eq!(
        hit(&[part("up", Some("Shell.PHP"), "text/plain", "x")]),
        [401]
    );
    // A field value is an argument. File content is not.
    assert_eq!(hit(&[part("note", None, "text/plain", "bad")]), [402]);
    assert!(hit(&[part("up", Some("a.txt"), "text/plain", "bad")]).is_empty());
    assert_eq!(hit(&[part("bad", Some("a.txt"), "text/plain", "x")]), [402]);
    // Each part type is read from the variable that rule 50 fills.
    let mixed = [
        part("a", None, "Text/Plain", "x"),
        part("b", None, "image/png", "x"),
    ];
    assert_eq!(hit(&mixed), [403]);
    assert_eq!(
        matched(&report, "/", &[("X-Filename", "a.php")], None),
        [401]
    );
}

#[test]
fn unsupported_rules_are_skipped_whole_with_a_reason() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("secret.data"), "x\n").unwrap();
    let base = |id| rule(id, "ARGS", "@rx a", "");
    let rules = [
        base(201),
        rule(202, "ARGS|REMOTE_ADDR", "@rx a", ""),
        rule(203, "ARGS", "@rx a", "t:sha1,"),
        rule(204, "ARGS", "@ipMatch 192.0.2.1", ""),
        rule(205, "ARGS", "@rx (", ""),
        base(206).replace("level/1", "level/2"),
        base(201),
        rule(207, "ARGS", "@within %{tx.allowed}", ""),
        rule(208, "ARGS", "@pmFromFile ../secret.data", ""),
        rule(209, "ARGS", "@pmFromFile missing.data", ""),
        base(210).replace(SCORE, "setvar:'tx.flag=1'"),
        base(211).replace("block", "deny"),
        rule(212, "RESPONSE_BODY", "@rx a", ""),
        rule(213, "ARGS:/(/", "@rx a", ""),
        base(214).replace("CRITICAL", "INFO"),
    ];
    let report = import(dir.path(), &rules, &[]);
    let expected = [
        (202, "unsupported variable REMOTE_ADDR"),
        (203, "unsupported transformation sha1"),
        (204, "unsupported operator @ipMatch"),
        (205, "unsupported or oversized expression"),
        (206, "outside explicit PL1"),
        (207, "macro in operand"),
        (208, "missing phrase file ../secret.data"),
        (209, "missing phrase file missing.data"),
        (210, "unsupported variable update"),
        (211, "requires block"),
        (212, "variable RESPONSE_BODY outside phase 2"),
        (213, "unsupported or oversized expression"),
        (214, "unsupported severity"),
    ];
    for (id, reason) in expected {
        assert_eq!(outcome(&report, id), reason, "{id}");
    }
    let reasons: Vec<_> = report["entries"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|entry| entry["outcome"]["reason"].as_str())
        .collect();
    assert!(reasons.contains(&"duplicate rule ID"));
    assert_eq!(report["program"]["rules"].as_array().unwrap().len(), 1);
}

#[test]
fn unreadable_input_is_a_usage_error() {
    let output = Command::new(env!("CARGO_BIN_EXE_arkgate"))
        .args(["import-crs", "does-not-exist.conf"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
}

#[test]
fn the_highest_level_to_translate_is_a_flag_that_defaults_to_one() {
    let dir = tempfile::tempdir().unwrap();
    let gate = |id: u32, level: u8| {
        format!(
            "SecRule TX:DETECTION_PARANOIA_LEVEL \"@lt {level}\" \\\n    \
             \"id:{id},phase:2,pass,nolog,skipAfter:END-PL{level}\""
        )
    };
    let second = rule(102, "ARGS", "@contains strict", "")
        .replace("paranoia-level/1", "paranoia-level/2")
        .replace("score_pl1", "score_pl2");
    let rules = [
        gate(11, 1),
        rule(101, "ARGS", "@contains cookie", ""),
        gate(12, 2),
        second,
        "SecMarker \"END-PL2\"".to_string(),
        "SecMarker \"END-PL1\"".to_string(),
    ];
    let stock = import(dir.path(), &rules, &[]);
    assert_eq!(
        stock,
        import(dir.path(), &rules, &["--paranoia-level", "1"])
    );
    assert_eq!(outcome(&stock, 12), "resolved at import: always applies");
    assert_eq!(outcome(&stock, 102), "outside explicit PL1");
    assert!(stock.get("paranoia_level").is_none());
    assert!(stock["program"]["rules"][0].get("level").is_none());

    let higher = import(dir.path(), &rules, &["--paranoia-level", "2"]);
    assert_eq!(outcome(&higher, 12), "resolved at import: never applies");
    assert_eq!(outcome(&higher, 102), "translated");
    assert_eq!(higher["paranoia_level"], 2);
    assert_eq!(higher["program"]["rules"][1]["level"], 2);
    assert_eq!(matched(&higher, "/?a=strict", &[], None), [102]);
    assert_eq!(matched(&stock, "/?a=strict", &[], None), [0u64; 0]);

    for level in ["0", "5", "two", "-1", "256"] {
        let output = Command::new(env!("CARGO_BIN_EXE_arkgate"))
            .args(["import-crs", "--paranoia-level", level])
            .arg(dir.path().join("rules.conf"))
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2), "level {level}");
        assert!(output.stdout.is_empty(), "level {level}");
    }
}
