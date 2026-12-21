//! The table for ClickHouse has to take what a proxy writes.
use arkgate_proxy::{AuditRecord, ListenerMode};
use std::collections::BTreeSet;

fn record() -> AuditRecord {
    AuditRecord {
        timestamp: 1,
        request_id: 1,
        policy: "p".into(),
        mode: ListenerMode::Waf,
        method: "GET".into(),
        protocol: "HTTP/1.1",
        host: None,
        path: None,
        user_agent: None,
        referer: None,
        origin: None,
        transform: Some("applied".into()),
        trace: Some("a3f09c1b7e24d5c8".into()),
        trace_context: Some("4bf92f3577b34da6a3ce929d0e0e4736".into()),
        cache: Some("hit".into()),
        aggregate: Some("partial".into()),
        aggregate_failed: Some(1),
        upstream: None,
        endpoint: None,
        headers: [("accept".to_string(), "*/*".to_string())].into(),
        country: None,
        asn: None,
        route: None,
        peer: "127.0.0.1".parse().unwrap(),
        ingress: None,
        client: "127.0.0.1".parse().unwrap(),
        identity_discarded: false,
        decision: "allow",
        reasons: Vec::new(),
        shadow_reasons: Vec::new(),
        matched: Vec::new(),
        score: None,
        engine_us: 0,
        total_us: 0,
        status: 200,
        behavior: None,
    }
}

#[test]
fn the_table_has_a_column_for_every_field_of_an_audit_record() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/adr/0039-optional-clickhouse-analytics.md"
    );
    let text = std::fs::read_to_string(path).unwrap();
    let table = text
        .split("CREATE TABLE arkgate_requests (")
        .nth(1)
        .unwrap();
    let table = table.split(") ENGINE").next().unwrap();
    let mut columns: Vec<(&str, &str)> = table
        .lines()
        .filter_map(|line| line.trim().trim_end_matches(',').split_once(' '))
        .collect();
    // The decision record keeps its statement. A column that came later is
    // a statement in the guide, which an operator runs on their table.
    let guide = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/admin.md");
    let guide = std::fs::read_to_string(guide).unwrap();
    let later = "ALTER TABLE arkgate_requests ADD COLUMN IF NOT EXISTS ";
    for added in guide.split(later).skip(1) {
        let statement = added.split('`').next().unwrap();
        let column = statement.split_once(' ').unwrap();
        assert!(column.1.contains("Nullable"), "{statement}");
        columns.push(column);
    }
    let names: BTreeSet<&str> = columns.iter().map(|(name, _)| *name).collect();

    let record = serde_json::to_value(record()).unwrap();
    let mut fields: BTreeSet<&str> = record
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    // The admin role adds these two to each event, and the table the third.
    fields.extend(["replica", "weight", "ingested_at"]);
    assert_eq!(names, fields);

    // The field of the behavior layer is the one field without a column.
    // The insert names `input_format_skip_unknown_fields`, so ClickHouse
    // leaves it out and keeps the row, as the guide says.
    let mut staged = self::record();
    staged.behavior = Some(arkgate_proxy::BehaviorRecord {
        mode: "shadow",
        entity: "ip",
        scores: [("auth", 50)].into(),
        stage: None,
        signals: Vec::new(),
    });
    let staged = serde_json::to_value(staged).unwrap();
    let without: Vec<&str> = staged
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    let without: Vec<&str> = without
        .into_iter()
        .filter(|name| !names.contains(name))
        .collect();
    assert_eq!(without, ["behavior"]);
    assert!(guide.contains("The `behavior` field of a proxy"));

    // A field that a request may not have needs a column that takes null.
    let later = [
        "transform",
        "trace",
        "cache",
        "trace_context",
        "aggregate",
        "aggregate_failed",
    ];
    for (name, value) in record.as_object().unwrap() {
        let kind = columns.iter().find(|(column, _)| column == name).unwrap().1;
        let null = value.is_null() || later.contains(&name.as_str());
        assert_eq!(null, kind.contains("Nullable"), "{name} {kind}");
    }
}
