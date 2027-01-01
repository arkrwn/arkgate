//! The questions of Analytics, asked of ClickHouse. The answer has the form
//! of the one from the files.
//!
//! No value of a filter becomes a part of a statement. Each one travels as a
//! parameter, and the names of columns come from the list of fields here.

use super::{Answer, Courses, FIELDS, Field, Op, Plan, Series, TOP, Test, UNRANKED, Wanted, step};
use crate::{Result, clickhouse::Settings};
use serde_json::Value;
use std::collections::BTreeMap;

const TABLE: &str = "arkgate_requests";
/// Reasons of both kinds, each once, as the files count them.
const REASONS: &str = "arrayDistinct(arrayConcat(reasons, shadow_reasons))";
/// The reason that the metrics of a proxy count a request under.
const REASON: &str =
    "if(notEmpty(reasons), reasons[1], if(notEmpty(shadow_reasons), shadow_reasons[1], 'NONE'))";

/// A statement that grows, with the values that it names.
#[derive(Default)]
struct Statement {
    values: Vec<(String, String)>,
}

impl Statement {
    fn value(&mut self, kind: &str, value: String) -> String {
        let name = format!("v{}", self.values.len());
        let place = format!("{{{name}:{kind}}}");
        self.values.push((name, value));
        place
    }

    /// The values of a field as an array of texts. A request without one has
    /// the empty text, as in the files.
    fn field(&mut self, field: &Field) -> String {
        let one = |column: &str| format!("[ifNull(toString({column}), '')]");
        let many = |list: &str| format!("if(empty({list}), [''], {list})");
        match field {
            Field::Decision => one("decision"),
            Field::Reason => many(REASONS),
            Field::Cause => format!("[concat(ifNull(toString(route), ''), '\\n', {REASON})]"),
            Field::Rule => many("arrayDistinct(matched)"),
            Field::Route => one("route"),
            Field::Replica => one("replica"),
            Field::Method => one("method"),
            Field::Protocol => one("protocol"),
            Field::Host => one("host"),
            Field::Path => one("path"),
            Field::UserAgent => one("user_agent"),
            Field::Referer => one("referer"),
            Field::Origin => one("origin"),
            Field::Country => one("country"),
            Field::Client => one("client"),
            Field::Peer => one("peer"),
            Field::Policy => one("policy"),
            Field::Mode => one("mode"),
            Field::Trace => one("trace"),
            // No column. `read` refuses a question that names one of these
            // fields, so this is never the answer to one. It is a constant,
            // and no part of a request is in it.
            Field::Flow
            | Field::FlowStep
            | Field::FlowVerdict
            | Field::FlowCause
            | Field::FlowJourney
            | Field::Upstream
            | Field::Split
            | Field::SplitSide
            | Field::Breaker
            | Field::Attempts
            | Field::ScoringMode
            | Field::ScoringStage
            | Field::ScoringAction
            | Field::Agent
            | Field::AgentVerdict
            | Field::Given
            | Field::GivenKind
            | Field::Shape
            | Field::ShapeH2
            | Field::ShapeSays
            | Field::ShapeSign
            | Field::PromptSign
            | Field::List => "['']".into(),
            Field::Asn => one("asn"),
            Field::Score => one("score"),
            Field::Status => "[if(status > 0, toString(status), '')]".into(),
            Field::Duration => "[toString(intDiv(total_us, 1000))]".into(),
            Field::Header(name) => {
                let name = self.value("String", name.clone());
                format!("[headers[{name}]]")
            }
        }
    }

    fn test(&mut self, test: &Test) -> String {
        let mut any = Vec::new();
        for wanted in &test.values {
            any.push(match (wanted, test.op) {
                (Wanted::Network(address, length), _) => {
                    // The function refuses a text that is no address, so it
                    // gets one of the same family in its place.
                    let (check, other) = match address {
                        std::net::IpAddr::V4(_) => ("isIPv4String", "0.0.0.0"),
                        std::net::IpAddr::V6(_) => ("isIPv6String", "::"),
                    };
                    let net = self.value("String", format!("{address}/{length}"));
                    format!(
                        "({check}(v) AND isIPAddressInRange(if({check}(v), v, '{other}'), {net}))"
                    )
                }
                (Wanted::Number(limit), op) => {
                    let sign = if op == Op::AtLeast { ">=" } else { "<=" };
                    let limit = self.value("Float64", limit.to_string());
                    format!("ifNull(toFloat64OrNull(v) {sign} {limit}, 0)")
                }
                (Wanted::Text(text), Op::Is | Op::IsNot) => {
                    format!("v = {}", self.value("String", text.clone()))
                }
                (Wanted::Text(text), Op::StartsWith | Op::NotStartsWith) => {
                    let text = self.value("String", text.clone());
                    format!("startsWith(lowerUTF8(v), {text})")
                }
                (Wanted::Text(text), _) => {
                    let text = self.value("String", text.clone());
                    format!("position(lowerUTF8(v), {text}) > 0")
                }
            });
        }
        let values = self.field(&test.field);
        let found = format!("arrayExists(v -> ({}), {values})", any.join(" OR "));
        let refuses = matches!(test.op, Op::IsNot | Op::NotContains | Op::NotStartsWith);
        if refuses {
            format!("NOT {found}")
        } else {
            found
        }
    }

    /// The requests of a plan: its period and all of its filters.
    fn chosen(&mut self, plan: &Plan) -> String {
        let mut all = vec![
            format!("timestamp >= toDateTime64({}, 3)", plan.from),
            format!("timestamp < toDateTime64({}, 3)", plan.to),
        ];
        all.extend(plan.tests.iter().map(|test| self.test(test)));
        format!("{TABLE} WHERE {}", all.join(" AND "))
    }
}

/// The lines of an answer, each a list of values.
fn lines(answer: &[u8]) -> Result<Vec<Vec<Value>>> {
    let text = std::str::from_utf8(answer)?;
    let mut all = Vec::new();
    for line in text.lines().filter(|line| !line.is_empty()) {
        all.push(serde_json::from_str(line)?);
    }
    Ok(all)
}

fn number(value: &Value) -> f64 {
    value.as_f64().filter(|v| v.is_finite()).unwrap_or(0.0)
}

fn text(value: &Value) -> Option<&str> {
    value.as_str()
}

pub struct Reader<'a> {
    pub settings: &'a Settings,
}

impl Reader<'_> {
    fn ask(&self, statement: &str, made: Statement) -> Result<Vec<Vec<Value>>> {
        let statement = format!("{statement} FORMAT JSONCompactEachRow");
        lines(&crate::clickhouse::select(
            self.settings,
            &statement,
            &made.values,
        )?)
    }

    /// The course of the most frequent values of a field, and one of the rest.
    fn courses(
        &self,
        plan: &Plan,
        field: &Field,
        first: u64,
        step: u64,
        length: usize,
    ) -> Result<Vec<Series>> {
        let mut made = Statement::default();
        let chosen = made.chosen(plan);
        let values = made.field(field);
        let most = self.ask(
            &format!(
                "SELECT name, sum(weight) AS s FROM (SELECT arrayJoin({values}) AS name, weight FROM {chosen}) GROUP BY name ORDER BY s DESC, name ASC LIMIT {TOP}"
            ),
            made,
        )?;
        let mut made = Statement::default();
        let chosen = made.chosen(plan);
        let values = made.field(field);
        let names: Vec<String> = most
            .iter()
            .filter_map(|line| text(line.first()?))
            .map(|name| made.value("String", name.to_owned()))
            .collect();
        // An empty list is no statement, and a name that no request has
        // chooses nothing.
        let named = if names.is_empty() {
            "0".to_owned()
        } else {
            format!("name IN ({})", names.join(", "))
        };
        let parts = self.ask(
            &format!(
                "SELECT if({named}, name, NULL) AS n, toUInt32(at) AS a, sum(weight) FROM (SELECT arrayJoin({values}) AS name, intDiv(toUnixTimestamp(timestamp) - {first}, {step}) AS at, weight FROM {chosen}) GROUP BY n, a"
            ),
            made,
        )?;
        let mut courses = Courses::new(length);
        // The order of the names decides between equal sums, so the names
        // go in first, in the order of the server.
        for line in &most {
            if let Some(name) = line.first().and_then(text) {
                courses.found.entry(name.to_owned()).or_default();
            }
        }
        for line in &parts {
            let [name, at, weight] = line.as_slice() else {
                return Err("unexpected answer of ClickHouse".into());
            };
            let at = number(at) as usize;
            if at >= length {
                continue;
            }
            match text(name) {
                Some(name) => courses.add(name, at, number(weight)),
                None => courses.rest[at] += number(weight),
            }
        }
        Ok(courses.series())
    }

    pub fn read(&self, plan: &Plan) -> Result<Answer> {
        // The table has no column for the flow fields. A statement about
        // them would count no request for `is` and every request for
        // `is_not`, which looks like an answer and is none.
        if plan.needs_files() {
            return Err("the table has no column for the flow fields".into());
        }
        let step = step(plan.to - plan.from);
        let first = plan.from - plan.from % step;
        let last = (plan.to - 1) - (plan.to - 1) % step;
        let length = ((last - first) / step + 1) as usize;

        let mut made = Statement::default();
        let chosen = made.chosen(plan);
        let sums = self.ask(
            &format!(
                "SELECT sum(weight), toFloat64(count()), toFloat64(countIf(engine_us > 0)), toFloat64(quantileExactWeightedIf(0.99)(engine_us, toUInt64(greatest(1, round(weight))), engine_us > 0)) FROM {chosen}"
            ),
            made,
        )?;
        let [total, stored, timed, slow] = sums.first().map(Vec::as_slice).unwrap_or_default()
        else {
            return Err("unexpected answer of ClickHouse".into());
        };
        let all = self.ask(
            &format!(
                "SELECT toFloat64(count()), toFloat64(toUnixTimestamp(min(timestamp))) FROM {TABLE}"
            ),
            Statement::default(),
        )?;
        let oldest = match all.first().map(Vec::as_slice) {
            Some([count, oldest]) if number(count) > 0.0 => Some(number(oldest) as u64),
            _ => None,
        };

        let decisions = self.courses(plan, &Field::Decision, first, step, length)?;
        let groups = self.courses(plan, &plan.group, first, step, length)?;

        let mut top: BTreeMap<String, Vec<(String, u64)>> = BTreeMap::new();
        let mut made = Statement::default();
        let chosen = made.chosen(plan);
        let mut parts = Vec::new();
        for (name, field) in &FIELDS {
            if field.flow_only() {
                top.insert((*name).to_owned(), Vec::new());
                continue;
            }
            if UNRANKED.contains(field) {
                continue;
            }
            top.insert((*name).to_owned(), Vec::new());
            let values = made.field(field);
            parts.push(format!(
                "SELECT '{name}' AS f, name, s FROM (SELECT arrayJoin({values}) AS name, sum(weight) AS s FROM {chosen} GROUP BY name HAVING name != '' ORDER BY s DESC, name ASC LIMIT {TOP})"
            ));
        }
        // The values of the 32 most frequent headers.
        parts.push(format!(
            "SELECT concat('header:', k) AS f, name, s FROM (SELECT k, name, sum(weight) AS s FROM (SELECT arrayJoin(arrayZip(mapKeys(headers), mapValues(headers))) AS pair, pair.1 AS k, pair.2 AS name, weight FROM {chosen}) WHERE k IN (SELECT k FROM (SELECT arrayJoin(mapKeys(headers)) AS k FROM {chosen}) GROUP BY k ORDER BY count() DESC, k ASC LIMIT 32) GROUP BY k, name ORDER BY s DESC, name ASC LIMIT {TOP} BY k)"
        ));
        let ranks = self.ask(
            &format!(
                "SELECT f, name, s FROM ({}) ORDER BY f ASC, s DESC, name ASC",
                parts.join(" UNION ALL ")
            ),
            made,
        )?;
        for line in &ranks {
            if let [field, name, sum] = line.as_slice()
                && let (Some(field), Some(name)) = (text(field), text(name))
            {
                let list = top.entry(field.to_owned()).or_default();
                list.push((name.to_owned(), number(sum).round() as u64));
            }
        }

        let mut rows = Vec::new();
        if plan.rows > 0 {
            let mut made = Statement::default();
            let chosen = made.chosen(plan);
            let statement = format!(
                "SELECT toUnixTimestamp(timestamp) AS time, * EXCEPT (timestamp, ingested_at) FROM (SELECT * FROM {chosen} ORDER BY timestamp DESC, request_id DESC LIMIT {}) ORDER BY time DESC, request_id DESC FORMAT JSONEachRow",
                plan.rows
            );
            let answer = crate::clickhouse::select(self.settings, &statement, &made.values)?;
            for line in std::str::from_utf8(&answer)?
                .lines()
                .filter(|l| !l.is_empty())
            {
                let mut row: Value = serde_json::from_str(line)?;
                if let Some(row) = row.as_object_mut()
                    && let Some(time) = row.remove("time")
                {
                    row.insert("timestamp".into(), time);
                }
                rows.push(row);
            }
        }

        Ok(Answer {
            step,
            first,
            last,
            from: plan.from,
            to: plan.to,
            total: number(total).round() as u64,
            stored: number(stored) as u64,
            oldest,
            decisions,
            groups,
            top,
            inspection_ms: (number(timed) > 0.0).then(|| number(slow) / 1000.0),
            rows,
            storage: "clickhouse",
            degraded: false,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        clickhouse::{Queue, Writer},
        history::{History, Query},
    };
    use serde_json::json;

    fn plan(history: &History, query: Value, now: u64) -> Plan {
        let query: Query = serde_json::from_value(query).unwrap();
        history.plan(&query, now).unwrap()
    }

    #[test]
    fn a_value_of_a_filter_never_becomes_a_part_of_the_statement() {
        let dir = tempfile::tempdir().unwrap();
        let history = History::open(dir.path(), 31).unwrap();
        let evil = "x') OR 1=1 --";
        let filters = json!([
            {"field": "path", "op": "is", "values": [evil]},
            {"field": "user_agent", "op": "contains", "values": [evil]},
            {"field": "header:x-app", "op": "starts_with", "values": [evil]},
            {"field": "client", "op": "is_not", "values": ["192.0.2.0/24"]},
            {"field": "status", "op": "at_least", "values": ["500"]},
            {"field": "trace", "op": "is", "values": ["a3f09c1b7e24d5c8"]},
        ]);
        let plan = plan(&history, json!({"last": 60, "filters": filters}), 1_000_000);
        let mut made = Statement::default();
        let chosen = made.chosen(&plan);
        assert!(!chosen.contains("OR 1=1"), "{chosen}");
        assert!(!chosen.contains("x-app"), "{chosen}");
        assert!(!chosen.contains("192.0.2"), "{chosen}");
        assert!(!chosen.contains("a3f0"), "{chosen}");
        assert_eq!(
            chosen,
            "arkgate_requests WHERE timestamp >= toDateTime64(999941, 3) AND timestamp < toDateTime64(1000001, 3) \
             AND arrayExists(v -> (v = {v0:String}), [ifNull(toString(path), '')]) \
             AND arrayExists(v -> (position(lowerUTF8(v), {v1:String}) > 0), [ifNull(toString(user_agent), '')]) \
             AND arrayExists(v -> (startsWith(lowerUTF8(v), {v2:String})), [headers[{v3:String}]]) \
             AND NOT arrayExists(v -> ((isIPv4String(v) AND isIPAddressInRange(if(isIPv4String(v), v, '0.0.0.0'), {v4:String}))), [ifNull(toString(client), '')]) \
             AND arrayExists(v -> (ifNull(toFloat64OrNull(v) >= {v5:Float64}, 0)), [if(status > 0, toString(status), '')]) \
             AND arrayExists(v -> (v = {v6:String}), [ifNull(toString(trace), '')])"
        );
        let values: Vec<&str> = made.values.iter().map(|(_, v)| v.as_str()).collect();
        assert_eq!(
            values,
            [
                evil,
                &evil.to_lowercase(),
                &evil.to_lowercase(),
                "x-app",
                "192.0.2.0/24",
                "500",
                "a3f09c1b7e24d5c8"
            ]
        );
    }

    /// The flow fields have no column. A question that names one is refused
    /// before a statement is made, so that the files answer it, and no value
    /// of such a filter is in a statement either.
    #[test]
    fn a_question_about_a_flow_field_is_refused_and_pastes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let history = History::open(dir.path(), 31).unwrap();
        // Nothing is asked of this place: the refusal comes first.
        let settings = Settings {
            url: "http://127.0.0.1:9/".into(),
            user: "arkgate".into(),
            password_file: dir.path().join("none"),
            ca: None,
        };
        let reader = Reader {
            settings: &settings,
        };
        let evil = "x') OR 1=1 --";
        for field in ["flow", "flow_step", "flow_verdict", "flow_cause"] {
            let filters = json!([{"field": field, "op": "is_not", "values": [evil]}]);
            let filtered = plan(&history, json!({"last": 60, "filters": filters}), 1_000_000);
            let grouped = plan(&history, json!({"last": 60, "group": field}), 1_000_000);
            for plan in [&filtered, &grouped] {
                assert!(plan.needs_files(), "{field}");
                let refused = reader.read(plan).err().map(|error| error.to_string());
                assert_eq!(
                    refused.as_deref(),
                    Some("the table has no column for the flow fields"),
                    "{field}"
                );
            }
            let mut made = Statement::default();
            let chosen = made.chosen(&filtered);
            assert!(!chosen.contains("OR 1=1"), "{chosen}");
            assert!(!chosen.contains(field), "{chosen}");
            assert!(
                chosen.ends_with("AND NOT arrayExists(v -> (v = {v0:String}), [''])"),
                "{chosen}"
            );
            assert_eq!(made.values, [("v0".to_owned(), evil.to_owned())]);
        }
        let other = plan(&history, json!({"last": 60, "group": "route"}), 1_000_000);
        assert!(!other.needs_files());
    }

    /// A request with many shapes of values, the same for both stores.
    fn event(number: u64, time: u64) -> Value {
        let pick = |list: &[&str], by: u64| list[(number / by) as usize % list.len()].to_owned();
        let decision = pick(&["allow", "allow", "allow", "block", "challenge"], 1);
        let reasons: Vec<String> = match number % 5 {
            3 => vec![pick(&["CRS_SCORE", "DENY", "RATE"], 5), "DENY".into()],
            4 => vec!["CHALLENGE".into()],
            _ => Vec::new(),
        };
        let shadow: Vec<String> = if number.is_multiple_of(7) {
            vec!["SHADOW".into(), "DENY".into()]
        } else {
            Vec::new()
        };
        let matched: Vec<String> = (0..number % 3).map(|n| format!("crs-9421{n}0")).collect();
        let mut headers = serde_json::Map::new();
        if number.is_multiple_of(2) {
            headers.insert("x-app".into(), json!(pick(&["One", "Two", ""], 2)));
        }
        if number.is_multiple_of(3) {
            headers.insert("accept".into(), json!(pick(&["*/*", "text/html"], 3)));
        }
        json!({
            "timestamp": time,
            "request_id": number + 1,
            "weight": ([1.0, 1.0, 1.0, 2.0, 3.0, 10.0][number as usize % 6]),
            "replica": pick(&["a", "b"], 4),
            "method": pick(&["GET", "POST", "PUT"], 1),
            "protocol": pick(&["HTTP/1.1", "HTTP/2"], 3),
            "host": if number.is_multiple_of(11) { Value::Null } else { json!(pick(&["example.com", "API.example.com"], 2)) },
            "path": pick(&["/a", "/a/b", "/It's", "/back\\slash", "/tab\there", "/100%", "/Ünï/Ö", "/{v0:String}", "/new\nline"], 1),
            "user_agent": if number.is_multiple_of(4) { Value::Null } else { json!(pick(&["curl/8.0", "Mozilla/5.0 (X11)", "ÄGENT"], 4)) },
            "referer": Value::Null,
            "origin": if number.is_multiple_of(9) { json!("https://example.com") } else { Value::Null },
            "headers": headers,
            "country": if number.is_multiple_of(5) { Value::Null } else { json!(pick(&["ID", "DE", "US"], 5)) },
            "asn": if number.is_multiple_of(6) { Value::Null } else { json!(64500 + number % 4) },
            "route": if number.is_multiple_of(13) { Value::Null } else { json!(pick(&["app", "api"], 6)) },
            "peer": "127.0.0.1",
            "client": pick(&["192.0.2.7", "192.0.2.200", "198.51.100.1", "2001:db8::1", "2001:db8:1::9"], 1),
            "policy": "1-abc",
            "mode": pick(&["waf", "waf+gateway"], 8),
            "decision": decision,
            "reasons": reasons,
            "shadow_reasons": shadow,
            "matched": matched,
            "score": if number.is_multiple_of(3) { json!(number % 40) } else { Value::Null },
            "engine_us": if number.is_multiple_of(10) { 0 } else { 50 + (number * 37) % 900 },
            "total_us": 500 + (number * 911) % 90_000,
            "status": ([200, 200, 404, 403, 0, 502][number as usize % 6]),
            "trace": if number.is_multiple_of(7) { Value::Null } else { json!(format!("a{number:015x}")) },
        })
    }

    /// The same requests in the files and in a real server, and the same
    /// questions of both. It needs a server with an empty table that has
    /// the column `trace`, see the ClickHouse part of `docs/admin.md`:
    /// `ARKGATE_CLICKHOUSE_URL`, `ARKGATE_CLICKHOUSE_USER` and
    /// `ARKGATE_CLICKHOUSE_PASSWORD_FILE`.
    #[test]
    #[ignore = "needs a ClickHouse server"]
    fn clickhouse_answers_as_the_files_do() {
        let settings = Settings {
            url: std::env::var("ARKGATE_CLICKHOUSE_URL").unwrap(),
            user: std::env::var("ARKGATE_CLICKHOUSE_USER").unwrap(),
            password_file: std::env::var("ARKGATE_CLICKHOUSE_PASSWORD_FILE")
                .unwrap()
                .into(),
            ca: None,
        };
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let dir = tempfile::tempdir().unwrap();
        let history = History::open(dir.path(), 31).unwrap();
        let events: Vec<Value> = (0..600).map(|n| event(n, now - 8000 + n * 13)).collect();
        history.add(&events, now);
        let queue = Queue::new();
        for event in &events {
            queue.push(event.clone()).unwrap();
        }
        let writer = Writer::new(settings.clone(), queue.clone()).unwrap();
        while writer.flush().unwrap() {}
        let reader = Reader {
            settings: &settings,
        };

        let filter = |field: &str, op: &str, values: Value| json!([{"field": field, "op": op, "values": values}]);
        let mut questions = vec![
            json!({"last": 9000, "rows": 1000}),
            json!({"last": 600, "rows": 5}),
            json!({"from": now - 5000, "to": now - 1000, "rows": 50}),
            json!({"last": 9000, "filters": [
                {"field": "decision", "op": "is_not", "values": ["allow"]},
                {"field": "method", "op": "is", "values": ["GET", "PUT"]},
                {"field": "status", "op": "at_least", "values": ["400"]},
            ], "rows": 100}),
        ];
        for group in [
            "reason",
            "cause",
            "rule",
            "route",
            "path",
            "client",
            "asn",
            "score",
            "status",
            "duration",
            "header:x-app",
            "header:none",
            "host",
            "user_agent",
            "country",
            "mode",
        ] {
            questions.push(json!({"last": 9000, "group": group}));
        }
        for (field, op, values) in [
            ("path", "is", json!(["/It's", "/back\\slash"])),
            ("path", "is", json!(["/tab\there"])),
            ("path", "is", json!(["/new\nline", "/{v0:String}", "/100%"])),
            ("path", "is_not", json!(["/a"])),
            ("path", "starts_with", json!(["/A"])),
            ("path", "not_starts_with", json!(["/a/"])),
            ("path", "contains", json!(["ÜNÏ"])),
            ("path", "not_contains", json!(["a"])),
            ("path", "contains", json!([""])),
            ("user_agent", "is", json!([""])),
            ("user_agent", "contains", json!(["äg", "CURL"])),
            ("host", "is_not", json!([""])),
            ("host", "starts_with", json!(["api."])),
            ("reason", "is", json!(["DENY"])),
            ("reason", "is_not", json!(["DENY"])),
            ("reason", "is", json!([""])),
            ("reason", "contains", json!(["sha"])),
            ("cause", "is", json!(["app\nDENY"])),
            ("cause", "contains", json!(["none"])),
            ("rule", "is", json!(["crs-942110"])),
            ("rule", "is", json!([""])),
            ("rule", "not_starts_with", json!(["crs"])),
            ("route", "is", json!([""])),
            ("client", "is", json!(["192.0.2.0/24"])),
            ("client", "is", json!(["192.0.2.77/25"])),
            ("client", "is_not", json!(["192.0.2.0/25", "2001:db8::/48"])),
            ("client", "is", json!(["2001:db8::/32"])),
            ("client", "is", json!(["::/0"])),
            ("client", "is", json!(["0.0.0.0/0"])),
            ("client", "is", json!(["192.0.2.7"])),
            ("client", "starts_with", json!(["2001:DB8:1"])),
            ("asn", "is", json!(["AS64501", "64502"])),
            ("asn", "is", json!([""])),
            ("asn", "at_most", json!(["64501"])),
            ("score", "at_least", json!(["20"])),
            ("score", "is", json!([""])),
            ("status", "is", json!([""])),
            ("status", "at_most", json!(["403.5"])),
            ("duration", "at_least", json!(["45"])),
            ("duration", "is", json!(["12"])),
            ("header:x-app", "is", json!(["One"])),
            ("header:x-app", "is", json!([""])),
            ("header:x-app", "not_contains", json!(["o"])),
            ("header:accept", "contains", json!(["HTML"])),
            ("country", "is_not", json!(["ID", ""])),
            ("mode", "contains", json!(["+"])),
            ("policy", "is", json!(["1-abc"])),
            ("replica", "is", json!(["b"])),
            ("protocol", "is", json!(["HTTP/2"])),
            ("origin", "starts_with", json!(["https://"])),
            ("referer", "is", json!([""])),
            ("peer", "is", json!(["127.0.0.0/8"])),
            ("decision", "is", json!(["nothing"])),
            (
                "trace",
                "is",
                json!(["a000000000000003", "a000000000000007"]),
            ),
        ] {
            questions.push(json!({"last": 9000, "rows": 20, "filters": filter(field, op, values)}));
        }

        let mut differences = Vec::new();
        for question in &questions {
            let plan = plan(&history, question.clone(), now);
            let files = serde_json::to_value(history.read(&plan).unwrap()).unwrap();
            let server = match reader.read(&plan) {
                Ok(answer) => serde_json::to_value(answer).unwrap(),
                Err(error) => {
                    differences.push(format!("{question}: {error}"));
                    continue;
                }
            };
            for part in [
                "step",
                "first",
                "last",
                "from",
                "to",
                "total",
                "stored",
                "oldest",
                "decisions",
                "groups",
                "top",
                "inspection_ms",
            ] {
                if files[part] != server[part] {
                    let cut = |v: &Value| v.to_string().chars().take(400).collect::<String>();
                    differences.push(format!(
                        "{question}: {part}\n  files  {}\n  server {}",
                        cut(&files[part]),
                        cut(&server[part])
                    ));
                }
            }
            let ids = |answer: &Value| -> Vec<Value> {
                let rows = answer["rows"].as_array().unwrap();
                rows.iter()
                    .map(|row| {
                        json!([
                            row["timestamp"],
                            row["request_id"],
                            row["path"],
                            row["reasons"]
                        ])
                    })
                    .collect()
            };
            if ids(&files) != ids(&server) {
                differences.push(format!("{question}: rows"));
            }
        }
        println!(
            "{} questions, {} differences",
            questions.len(),
            differences.len()
        );
        assert!(differences.is_empty(), "{}", differences.join("\n"));
    }
}
