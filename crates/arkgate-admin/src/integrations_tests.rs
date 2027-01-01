//! Tests of the destinations, the audit stream and the audit export through
//! the API: who may change them, what is written down, what is shown.

use super::hardening::{Who, request, send, sign_in, single};
use super::{Api, Request, now};
use crate::journal::Private;
use serde_json::{Value, json};

const PASSWORD: &str = "synthetic-password-1";
const SECRET_URL: &str = "https://hooks.example.com/services/T0/B0/SYNTHETIC_SECRET_PATH";
const SECRET_VALUE: &str = "Splunk SYNTHETIC_HEADER_VALUE";

fn chat() -> Value {
    json!({"password": PASSWORD, "name": "chat", "kind": "slack", "url": SECRET_URL,
        "events": ["alert"]})
}

fn collector() -> Value {
    json!({"password": PASSWORD, "name": "siem", "kind": "collector",
        "url": "https://siem.example.com/in", "header": "Authorization",
        "value": SECRET_VALUE, "events": ["alert", "change"]})
}

fn token(api: &Api, root: &Who, scope: &str) -> String {
    let grant = json!({"name": "ci", "expires": now() + 3600, "scope": scope});
    send(api, root, "POST", "tokens", grant).body["token"]
        .as_str()
        .unwrap()
        .to_owned()
}

fn with_token(api: &Api, key: &str, method: &str, path: &str, body: Value) -> super::Reply {
    let mut r = request(method, path, body);
    r.authorization = Some(format!("Bearer {key}"));
    r.origin = None;
    api.handle(&r)
}

fn log(api: &Api, who: &Who) -> Vec<Value> {
    let reply = with_query(api, who, "limit=500");
    assert_eq!(reply.status, 200, "{}", reply.body);
    reply.body["entries"].as_array().unwrap().clone()
}

fn with_query(api: &Api, who: &Who, query: &str) -> super::Reply {
    let mut r: Request = request("GET", "audit", json!({}));
    r.cookie = who.cookie.clone();
    r.csrf = who.csrf.clone();
    r.query = query.into();
    api.handle(&r)
}

fn body_text(reply: &super::Reply) -> String {
    match &reply.file {
        Some(file) => String::from_utf8(file.bytes.clone()).unwrap(),
        None => reply.body.to_string(),
    }
}

#[test]
fn an_admin_makes_changes_tests_and_removes_destinations_with_a_password() {
    let t = single();
    let root = sign_in(&t.a, "root");
    // The password is checked first.
    let mut bad = chat();
    bad["password"] = json!("wrong");
    assert_eq!(send(&t.a, &root, "POST", "destinations", bad).status, 403);
    let made = send(&t.a, &root, "POST", "destinations", chat());
    assert_eq!(made.status, 201, "{}", made.body);
    let id = made.body["id"].as_str().unwrap().to_owned();
    let siem = send(&t.a, &root, "POST", "destinations", collector());
    assert_eq!(siem.status, 201, "{}", siem.body);
    // A name is used once and a header that a client sets is checked.
    assert_eq!(
        send(&t.a, &root, "POST", "destinations", chat()).status,
        422
    );
    let mut host = collector();
    host["name"] = json!("other");
    host["header"] = json!("Host");
    assert_eq!(send(&t.a, &root, "POST", "destinations", host).status, 422);
    // Unknown fields are refused.
    let mut odd = chat();
    odd["name"] = json!("odd");
    odd["verify"] = json!(false);
    assert_eq!(send(&t.a, &root, "POST", "destinations", odd).status, 400);
    let change = json!({"password": PASSWORD, "events": ["proxy"]});
    let path = format!("destinations/{id}/change");
    assert_eq!(send(&t.a, &root, "POST", &path, change).status, 200);
    let list = send(&t.a, &root, "GET", "destinations", json!({}));
    assert_eq!(list.status, 200);
    let shown = list.body["destinations"].as_array().unwrap();
    let one = shown.iter().find(|d| d["id"] == id.as_str()).unwrap();
    assert_eq!(one["events"], json!(["proxy"]));
    let test = format!("destinations/{id}/test");
    assert_eq!(
        send(&t.a, &root, "POST", &test, json!({})).status,
        202,
        "a test needs no password"
    );
    let gone = format!("destinations/{id}/remove");
    assert_eq!(
        send(&t.a, &root, "POST", &gone, json!({"password": "no"})).status,
        403
    );
    assert_eq!(
        send(&t.a, &root, "POST", &gone, json!({"password": PASSWORD})).status,
        200
    );
    // The stream names destinations that exist.
    let siem_id = siem.body["id"].as_str().unwrap();
    let stream = json!({"password": PASSWORD, "destinations": [siem_id]});
    assert_eq!(
        send(&t.a, &root, "POST", "destinations/stream", stream).status,
        200
    );
    let nothing = json!({"password": PASSWORD, "destinations": ["nope"]});
    assert_eq!(
        send(&t.a, &root, "POST", "destinations/stream", nothing).status,
        422
    );
    // Every change is in the log, and the secrets are in no entry.
    let all = log(&t.a, &root);
    let actions: Vec<&str> = all.iter().map(|e| e["action"].as_str().unwrap()).collect();
    for want in [
        "destination-create",
        "destination-change",
        "destination-test",
        "destination-remove",
        "destination-stream",
    ] {
        assert!(actions.contains(&want), "{want} in {actions:?}");
    }
    let text = std::fs::read_to_string(t.a.journal.path()).unwrap();
    for secret in [
        "SYNTHETIC_SECRET_PATH",
        "SYNTHETIC_HEADER_VALUE",
        "hooks.example.com",
    ] {
        assert!(!text.contains(secret), "{secret}");
    }
}

#[test]
fn a_failed_change_of_a_destination_leaves_an_outcome_and_no_secret_in_an_answer() {
    let t = single();
    let root = sign_in(&t.a, "root");
    let mut bad = chat();
    bad["url"] = json!("http://hooks.example.com/SYNTHETIC_SECRET_PATH");
    let reply = send(&t.a, &root, "POST", "destinations", bad);
    assert_eq!(reply.status, 422);
    assert!(!reply.body.to_string().contains("SYNTHETIC_SECRET_PATH"));
    // A change that is refused before it starts leaves no entry of intent.
    let all = log(&t.a, &root);
    assert!(!all.iter().any(|e| e["action"] == "destination-create"));
    // A wrong password is a failure that the log says.
    let mut wrong = chat();
    wrong["password"] = json!("wrong");
    assert_eq!(send(&t.a, &root, "POST", "destinations", wrong).status, 403);
    let all = log(&t.a, &root);
    assert!(
        all.iter()
            .any(|e| e["action"] == "destination-change-failed")
    );
    assert!(!all.iter().any(|e| e["action"] == "destination-create"));
    let id = send(&t.a, &root, "POST", "destinations", collector()).body["id"]
        .as_str()
        .unwrap()
        .to_owned();
    for (method, path) in [("GET", "destinations".to_owned())] {
        let shown = send(&t.a, &root, method, &path, json!({})).body.to_string();
        for secret in ["SYNTHETIC_HEADER_VALUE", "siem.example.com/in"] {
            assert!(!shown.contains(secret), "{secret}");
        }
        assert!(shown.contains(&id));
    }
}

#[test]
fn only_an_admin_with_a_session_reaches_the_destinations() {
    let t = single();
    let (root, ada, cleo) = (
        sign_in(&t.a, "root"),
        sign_in(&t.a, "ada"),
        sign_in(&t.a, "cleo"),
    );
    for who in [&ada, &cleo] {
        assert_eq!(
            send(&t.a, who, "GET", "destinations", json!({})).status,
            403
        );
        assert_eq!(send(&t.a, who, "POST", "destinations", chat()).status, 403);
        let stream = json!({"password": PASSWORD, "destinations": []});
        assert_eq!(
            send(&t.a, who, "POST", "destinations/stream", stream).status,
            403
        );
    }
    // A token of an admin, whatever its scope, creates none and reads none.
    for scope in ["read", "write"] {
        let key = token(&t.a, &root, scope);
        for (method, path, body) in [
            ("GET", "destinations", json!({})),
            ("POST", "destinations", chat()),
            (
                "POST",
                "destinations/stream",
                json!({"password": PASSWORD, "destinations": []}),
            ),
            ("POST", "destinations/x/test", json!({})),
        ] {
            let reply = with_token(&t.a, &key, method, path, body);
            assert!(
                matches!(reply.status, 401 | 403 | 404),
                "{scope} {method} {path}: {}",
                reply.status
            );
        }
    }
    let list = send(&t.a, &root, "GET", "destinations", json!({}));
    assert_eq!(list.body["destinations"].as_array().unwrap().len(), 0);
}

#[test]
fn a_declared_syslog_destination_is_listed_and_cannot_be_changed_by_the_web() {
    let more = "syslog name=\"siem\" address=\"127.0.0.1:5514\" transport=\"udp\"\n";
    let t = super::hardening::two_with(more);
    let root = sign_in(&t.a, "root");
    let list = send(&t.a, &root, "GET", "destinations", json!({}));
    let first = &list.body["destinations"][0];
    assert_eq!(first["id"], "syslog:siem");
    assert_eq!(first["declared"], true);
    for path in [
        "destinations/syslog:siem/change",
        "destinations/syslog:siem/remove",
    ] {
        let reply = send(&t.a, &root, "POST", path, json!({"password": PASSWORD}));
        assert_eq!(reply.status, 422, "{path}");
    }
    let stream = json!({"password": PASSWORD, "destinations": ["syslog:siem"]});
    assert_eq!(
        send(&t.a, &root, "POST", "destinations/stream", stream).status,
        200
    );
}

fn seed(api: &Api) {
    let with = |who: &str, action: &str, target: &str, detail: &str, private: Private<'_>| {
        api.journal
            .write_with(
                who,
                Some("10.9.8.7".parse().unwrap()),
                action,
                target,
                detail,
                private,
            )
            .unwrap();
    };
    with(
        "oidc:ab",
        "sign-in",
        "",
        "groups ops",
        Private {
            contact: Some("zed@example.com"),
            subject: Some("subj-zed"),
        },
    );
    with(
        "ada",
        "propose",
        "7",
        "=cmd|' /C calc'!A0",
        Private::default(),
    );
    with("ada", "approve", "7", "", Private::default());
}

#[test]
fn the_export_hides_the_same_things_in_every_format() {
    let t = single();
    seed(&t.a);
    let (root, cleo) = (sign_in(&t.a, "root"), sign_in(&t.a, "cleo"));
    let key = token(&t.a, &root, "read");
    for format in ["json", "csv", "ndjson"] {
        let query = format!("format={format}");
        let admin = body_text(&with_query(&t.a, &root, &query));
        for shown in ["zed@example.com", "10.9.8.7", "subj-zed"] {
            assert!(admin.contains(shown), "admin {format} {shown}");
        }
        let viewer = body_text(&with_query(&t.a, &cleo, &query));
        assert!(
            !viewer.contains("zed@example.com") && !viewer.contains("subj-zed"),
            "viewer {format}"
        );
        assert!(
            viewer.contains("10.9.8.7"),
            "a viewer session sees the peer"
        );
        let mut r = request("GET", "audit", json!({}));
        r.authorization = Some(format!("Bearer {key}"));
        r.origin = None;
        r.query = query.clone();
        let reply = t.a.handle(&r);
        assert_eq!(reply.status, 200, "{format}");
        let bearer = body_text(&reply);
        for hidden in ["zed@example.com", "subj-zed", "10.9.8.7"] {
            assert!(!bearer.contains(hidden), "token {format} {hidden}");
        }
        assert!(bearer.contains("oidc:ab"));
    }
}

#[test]
fn the_export_filters_formats_and_writes_itself_down() {
    let t = single();
    seed(&t.a);
    let root = sign_in(&t.a, "root");
    let reply = with_query(&t.a, &root, "format=csv&actor=ada&action=propose");
    assert_eq!(reply.status, 200);
    let file = reply.file.as_ref().unwrap();
    assert_eq!(file.kind, "text/csv; charset=utf-8");
    assert!(file.name.starts_with("arkgate-audit-") && file.name.ends_with(".csv"));
    let text = String::from_utf8(file.bytes.clone()).unwrap();
    assert_eq!(text.split("\r\n").filter(|l| !l.is_empty()).count(), 2);
    assert!(text.contains("'=cmd|"), "a formula is neutralised: {text}");
    // JSON stays a body, ndjson is a file with one object a line.
    let json = with_query(&t.a, &root, "limit=1");
    assert!(json.file.is_none());
    assert_eq!(json.body["entries"].as_array().unwrap().len(), 1);
    let lines = with_query(&t.a, &root, "format=ndjson&actor=ada");
    let text = String::from_utf8(lines.file.unwrap().bytes).unwrap();
    for line in text.lines() {
        assert_eq!(serde_json::from_str::<Value>(line).unwrap()["who"], "ada");
    }
    // Bad filters are refused, not ignored.
    for bad in [
        "limit=10001",
        "limit=0",
        "format=xml",
        "from=x",
        "actor=a&actor=b",
        "unknown=1",
        "from=9&to=1",
    ] {
        assert_eq!(with_query(&t.a, &root, bad).status, 422, "{bad}");
    }
    // The two exports are one entry: at most one a minute for a caller. The
    // plain one is not an export.
    let all = log(&t.a, &root);
    let exports = all.iter().filter(|e| e["action"] == "audit-export").count();
    assert_eq!(exports, 1);
}

#[test]
fn a_collector_needs_its_value_again_for_a_new_address_and_the_log_names_fields() {
    let t = single();
    let root = sign_in(&t.a, "root");
    let id = send(&t.a, &root, "POST", "destinations", collector()).body["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let path = format!("destinations/{id}/change");
    let alone = json!({"password": PASSWORD, "url": "https://other.example.com/in"});
    let reply = send(&t.a, &root, "POST", &path, alone);
    assert_eq!(reply.status, 422, "{}", reply.body);
    assert!(reply.body.to_string().contains("entered again"));
    let header = json!({"password": PASSWORD, "header": "X-Key"});
    assert_eq!(send(&t.a, &root, "POST", &path, header).status, 422);
    let both = json!({"password": PASSWORD, "url": "https://other.example.com/in",
        "value": "SYNTHETIC_NEW_VALUE"});
    assert_eq!(send(&t.a, &root, "POST", &path, both).status, 200);
    let all = log(&t.a, &root);
    let entry = all
        .iter()
        .find(|e| e["action"] == "destination-change")
        .unwrap();
    assert_eq!(entry["detail"], "fields: url value");
    let text = std::fs::read_to_string(t.a.journal.path()).unwrap();
    for secret in ["SYNTHETIC_NEW_VALUE", "other.example.com"] {
        assert!(!text.contains(secret), "{secret}");
    }
}

#[test]
fn exports_are_limited_for_a_caller_and_the_audit_log_has_its_own_pool() {
    let t = single();
    seed(&t.a);
    let root = sign_in(&t.a, "root");
    for n in 0..6 {
        let reply = with_query(&t.a, &root, "format=csv");
        assert_eq!(reply.status, 200, "export {n}");
    }
    let seventh = with_query(&t.a, &root, "format=csv");
    assert_eq!(seventh.status, 429);
    assert!(seventh.retry_after.is_some_and(|wait| wait >= 1));
    // The page itself (json) is not an export.
    assert_eq!(with_query(&t.a, &root, "limit=5").status, 200);
    // Six exports left one entry that says so, and not six.
    let all = log(&t.a, &root);
    let entries: Vec<&Value> = all
        .iter()
        .filter(|e| e["action"] == "audit-export")
        .collect();
    assert_eq!(entries.len(), 1);
    // Two searches of the log at once take its pool, and only its pool.
    let other = single();
    let who = sign_in(&other.a, "root");
    other
        .a
        .audit_searches
        .store(2, std::sync::atomic::Ordering::Relaxed);
    let busy = with_query(&other.a, &who, "limit=5");
    assert_eq!(busy.status, 503);
    assert!(busy.retry_after.is_some());
    other
        .a
        .audit_searches
        .store(0, std::sync::atomic::Ordering::Relaxed);
    other
        .a
        .searches
        .store(super::MAX_SEARCHES, std::sync::atomic::Ordering::Relaxed);
    assert_eq!(
        with_query(&other.a, &who, "limit=5").status,
        200,
        "analytics being busy does not block it"
    );
}
