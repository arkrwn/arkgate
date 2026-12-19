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
        transform: None,
        trace: None,
        cache: None,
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
    let columns: Vec<(&str, &str)> = table
        .lines()
        .filter_map(|line| line.trim().trim_end_matches(',').split_once(' '))
        .collect();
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

    // A field that a request may not have needs a column that takes null.
    for (name, value) in record.as_object().unwrap() {
        let kind = columns.iter().find(|(column, _)| column == name).unwrap().1;
        assert_eq!(value.is_null(), kind.contains("Nullable"), "{name} {kind}");
    }
}
