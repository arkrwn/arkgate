//! Tests of the hardening after review: two admin
//! processes on one state, as two `Api` values on one directory.

use super::{Api, Reply, Request, now};
use crate::{accounts::Role, config::Config, fleet::Fleet};
use serde_json::{Value, json};
use std::{fs, path::Path};

const PASSWORD: &str = "synthetic-password-1";
const FIRST: &str = "schema-version 1\nroute \"app\" {\n    match path-prefix=\"/\"\n    upstream \"app\"\n    on-engine-error \"fail-closed\"\n}\n";

pub(super) struct Two {
    pub dir: tempfile::TempDir,
    pub a: Api,
    pub b: Api,
}

pub(super) struct Who {
    pub cookie: String,
    pub csrf: String,
}

fn config(dir: &Path, more: &str) -> Config {
    let text = "state \"admin\"\nstore \"store\"\nfiles \"files\"\ninitial \"policy.kdl\"\nbind \"127.0.0.1:443\"\n";
    fs::write(dir.join("admin.kdl"), format!("{text}{more}")).unwrap();
    Config::load(&dir.join("admin.kdl")).unwrap()
}

pub(super) fn two_with(more: &str) -> Two {
    build(true, more)
}

/// The same without `shared-state`: one process, no lock of the cluster.
pub(super) fn single() -> Two {
    build(false, "")
}

fn build(shared: bool, more: &str) -> Two {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("policy.kdl"), FIRST).unwrap();
    fs::create_dir(dir.path().join("files")).unwrap();
    let more = if shared {
        format!("shared-state #true\n{more}")
    } else {
        more.to_owned()
    };
    let cfg = config(dir.path(), &more);
    let a = Api::open(&cfg, Fleet::new(&[])).unwrap();
    let b = Api::open(&cfg, Fleet::new(&[])).unwrap();
    let set = |name, roles: &[Role]| a.accounts.set(name, roles, PASSWORD).unwrap();
    set("root", &[Role::Admin]);
    set("ada", &[Role::Editor, Role::Approver]);
    set("cleo", &[Role::Viewer]);
    Two { dir, a, b }
}

pub(super) fn two() -> Two {
    two_with("")
}

pub(super) fn request(method: &str, path: &str, body: Value) -> Request {
    Request {
        method: method.into(),
        path: format!("/api/v1/{path}"),
        peer: Some("127.0.0.1".parse().unwrap()),
        host: "localhost".into(),
        origin: Some("https://localhost".into()),
        content_type: "application/json".into(),
        body: serde_json::to_vec(&body).unwrap(),
        ..Request::default()
    }
}

pub(super) fn sign_in(api: &Api, name: &str) -> Who {
    let body = json!({"name": name, "password": PASSWORD});
    let reply = api.handle(&request("POST", "session", body));
    assert_eq!(reply.status, 200);
    Who {
        cookie: reply.cookie.unwrap().split(';').next().unwrap().into(),
        csrf: reply.body["csrf"].as_str().unwrap().into(),
    }
}

pub(super) fn send(api: &Api, who: &Who, method: &str, path: &str, body: Value) -> Reply {
    let mut request = request(method, path, body);
    request.cookie = who.cookie.clone();
    request.csrf = who.csrf.clone();
    api.handle(&request)
}

/// A session of an identity of the sign-in provider, made on `api`.
fn remote_session(api: &Api, name: &str) -> Who {
    let started = api
        .sessions
        .create(
            name,
            "",
            Some(vec![Role::Viewer]),
            Vec::new(),
            Some("127.0.0.1".parse().unwrap()),
            now(),
        )
        .unwrap();
    Who {
        cookie: format!("{}={}", super::COOKIE, started.token),
        csrf: started.csrf,
    }
}

fn password() -> Value {
    json!({"password": PASSWORD})
}

#[test]
fn a_remote_identity_disabled_on_one_process_stays_disabled_on_the_other() {
    let t = two();
    assert!(t.b.remotes.seen("alice", &[Role::Viewer], &[]).unwrap());
    let alice = remote_session(&t.b, "alice");
    assert_eq!(send(&t.a, &alice, "GET", "session", json!({})).status, 200);
    let root = sign_in(&t.a, "root");
    let off = send(&t.a, &root, "POST", "members/alice/disable", password());
    assert_eq!(off.status, 200);
    // The session of the other process is over and cannot come back.
    assert_eq!(send(&t.b, &alice, "GET", "session", json!({})).status, 401);
    assert!(!t.b.remotes.seen("alice", &[Role::Viewer], &[]).unwrap());
    // The refused sign-in did not write its stale list over the change.
    assert!(t.a.remotes.is_disabled("alice"));
    assert!(t.b.remotes.is_disabled("alice"));
    let text = fs::read_to_string(t.dir.path().join("admin/remote-members.json")).unwrap();
    assert!(text.contains("\"disabled\": true"));
}

#[test]
fn a_sign_in_on_one_process_does_not_undo_a_note_made_on_the_other() {
    let t = two();
    t.a.remotes.seen("alice", &[Role::Viewer], &[]).unwrap();
    t.b.remotes.seen("bob", &[Role::Viewer], &[]).unwrap();
    // B has the list as of its own write. A edits, then B signs in again.
    let root = sign_in(&t.a, "root");
    let body = json!({"password": PASSWORD, "note": "the one from finance"});
    let done = send(&t.a, &root, "POST", "members/alice/profile", body);
    assert_eq!(done.status, 200);
    t.b.remotes.seen("bob", &[Role::Viewer], &[]).unwrap();
    let alice = t.b.remotes.find("alice").unwrap().unwrap();
    assert_eq!(alice.note, "the one from finance");
    assert_eq!(t.b.remotes.list().unwrap().len(), 2);
}

#[test]
fn ending_all_sessions_of_a_member_reaches_the_shared_table() {
    let t = two();
    t.b.remotes.seen("alice", &[Role::Viewer], &[]).unwrap();
    let alice = remote_session(&t.b, "alice");
    let again = remote_session(&t.a, "alice");
    let root = sign_in(&t.a, "root");
    let ended = send(
        &t.a,
        &root,
        "POST",
        "members/alice/end-sessions",
        password(),
    );
    assert_eq!(ended.status, 200);
    assert_eq!(ended.body["ended"], 2);
    for who in [&alice, &again] {
        assert_eq!(send(&t.b, who, "GET", "session", json!({})).status, 401);
    }
}

#[test]
fn a_session_table_that_fails_is_an_error_and_not_a_signed_out_person() {
    let t = two();
    let cleo = sign_in(&t.a, "cleo");
    let root = sign_in(&t.a, "root");
    // A directory where the lock file of the table is makes every change fail.
    let lock = t.dir.path().join("admin/cluster/sessions.lock");
    fs::remove_file(&lock).unwrap();
    fs::create_dir(&lock).unwrap();
    let out = send(&t.a, &cleo, "DELETE", "session", json!({}));
    assert_eq!(out.status, 503);
    assert!(out.cookie.is_some(), "the cookie is cleared in any case");
    // The session is still valid, which is why the answer is not a 200.
    assert_eq!(send(&t.a, &cleo, "GET", "session", json!({})).status, 200);
    let all = send(&t.a, &root, "POST", "members/cleo/end-sessions", password());
    assert_eq!(all.status, 503);
}

#[test]
fn every_documented_route_has_a_class() {
    let doc = crate::openapi::document();
    let mut count = 0;
    for (path, ops) in doc["paths"].as_object().unwrap() {
        let filled: Vec<String> = path
            .trim_start_matches('/')
            .split('/')
            .map(|p| {
                if p.starts_with('{') {
                    "x".into()
                } else {
                    p.to_owned()
                }
            })
            .collect();
        let parts: Vec<&str> = filled.iter().map(String::as_str).collect();
        for method in ops.as_object().unwrap().keys() {
            let upper = method.to_uppercase();
            assert!(
                super::shared_api::route_of(&upper, &parts).is_some(),
                "{upper} {path} has no class"
            );
            count += 1;
        }
    }
    assert!(count > 40);
}

#[test]
fn the_change_lock_is_taken_only_after_the_login_and_only_for_a_change() {
    use std::time::{Duration, Instant};
    let t = two();
    let ada = sign_in(&t.a, "ada");
    let cleo = sign_in(&t.a, "cleo");
    let lock = t.dir.path().join("admin/cluster/write.lock");
    // Somebody holds the lock of every change.
    let _held = crate::cluster::lock_file(&lock, true, Duration::from_secs(1)).unwrap();
    let started = Instant::now();
    // Not signed in, wrong request token, another origin: refused at once.
    let anonymous = request("POST", "proposals", json!({}));
    assert_eq!(t.a.handle(&anonymous).status, 401);
    let mut forged = request("POST", "proposals", json!({}));
    forged.cookie = ada.cookie.clone();
    forged.csrf = "wrong".into();
    assert_eq!(t.a.handle(&forged).status, 403);
    forged.csrf = ada.csrf.clone();
    forged.origin = Some("https://example.com".into());
    assert_eq!(t.a.handle(&forged).status, 403);
    // Reads that are posts do not wait for it.
    let text = json!({"text": FIRST});
    assert_eq!(send(&t.a, &ada, "POST", "policy/check", text).status, 200);
    let asked = json!({"last": 5});
    let map = send(&t.a, &ada, "POST", "analytics", asked);
    assert_eq!(map.status, 200);
    assert_eq!(send(&t.a, &cleo, "GET", "versions", json!({})).status, 200);
    // A viewer cannot make the others wait: an unknown path and every change
    // route that needs a permission that the viewer lacks are refused before
    // the lock is asked for.
    assert_eq!(
        send(&t.a, &cleo, "POST", "nothing/here", json!({})).status,
        404
    );
    assert_eq!(
        send(&t.a, &cleo, "DELETE", "nothing", json!({})).status,
        404
    );
    let doc = crate::openapi::document();
    let mut tried = 0;
    for (path, ops) in doc["paths"].as_object().unwrap() {
        let filled: Vec<String> = path
            .trim_start_matches('/')
            .split('/')
            .map(|p| {
                if p.starts_with('{') {
                    "x".into()
                } else {
                    p.to_owned()
                }
            })
            .collect();
        let parts: Vec<&str> = filled.iter().map(String::as_str).collect();
        for method in ops.as_object().unwrap().keys() {
            let upper = method.to_uppercase();
            let route = super::shared_api::route_of(&upper, &parts).unwrap();
            if route.class == super::shared_api::Class::Change && route.needs.is_some() {
                let reply = send(&t.a, &cleo, &upper, &filled.join("/"), json!({}));
                assert_eq!(reply.status, 403, "{upper} {path}");
                tried += 1;
            }
        }
    }
    assert!(tried > 20);
    assert!(started.elapsed() < Duration::from_secs(5));
}

/// A change that waits for the lock of the cluster is checked again when it
/// gets it. `undo` takes the authority away while the request waits.
fn waits_then_is_refused(more: &str, make: impl FnOnce(&Two) -> Request, undo: impl FnOnce(&Two)) {
    use std::time::Duration;
    let t = two_with(more);
    let asked = make(&t);
    let lock = t.dir.path().join("admin/cluster/write.lock");
    let held = crate::cluster::lock_file(&lock, true, Duration::from_secs(1)).unwrap();
    let reply = std::thread::scope(|scope| {
        let waiting = scope.spawn(|| t.a.handle(&asked));
        std::thread::sleep(Duration::from_millis(500));
        assert!(!waiting.is_finished(), "the request waits for the lock");
        undo(&t);
        drop(held);
        waiting.join().unwrap()
    });
    assert_eq!(reply.status, 401, "{}", reply.body);
    assert!(t.a.policies.proposals(100).is_empty());
}

fn proposal(who: &Who) -> Request {
    let text = FIRST.replace("fail-closed", "fail-open");
    let mut r = request(
        "POST",
        "proposals",
        json!({"base": 1, "summary": "Change", "text": text}),
    );
    r.cookie = who.cookie.clone();
    r.csrf = who.csrf.clone();
    r
}

#[test]
fn a_change_that_waited_for_the_lock_is_refused_when_the_session_ended() {
    let token = std::cell::RefCell::new(String::new());
    waits_then_is_refused(
        "",
        |t| {
            let ada = sign_in(&t.a, "ada");
            *token.borrow_mut() = ada.cookie.split_once('=').unwrap().1.to_owned();
            proposal(&ada)
        },
        |t| t.b.sessions.end(&token.borrow()).unwrap(),
    );
}

#[test]
fn a_change_that_waited_for_the_lock_is_refused_when_the_account_was_disabled() {
    waits_then_is_refused(
        "",
        |t| proposal(&sign_in(&t.a, "ada")),
        |t| {
            t.b.accounts
                .edit("ada", |a| {
                    a.disabled = true;
                    a.credential = "gone".into();
                    Ok(())
                })
                .unwrap();
        },
    );
}

#[test]
fn a_change_that_waited_for_the_lock_is_refused_when_the_token_was_revoked() {
    waits_then_is_refused(
        "",
        |t| {
            t.a.accounts.set("tok", &[Role::Editor], PASSWORD).unwrap();
            let owner = sign_in(&t.a, "tok");
            let grant = json!({"name": "ci", "expires": now() + 3600, "scope": "write"});
            let made = send(&t.a, &owner, "POST", "tokens", grant);
            let key = made.body["token"].as_str().unwrap().to_owned();
            let text = FIRST.replace("fail-closed", "fail-open");
            let mut r = request(
                "POST",
                "proposals",
                json!({"base": 1, "summary": "c", "text": text}),
            );
            r.authorization = Some(format!("Bearer {key}"));
            r.origin = None;
            r
        },
        |t| {
            // Another process revoked it: the file changed and the
            // generation moved.
            fs::write(t.dir.path().join("admin/tokens.json"), "[]").unwrap();
            fs::write(
                t.dir.path().join("admin/cluster/generation"),
                "00000000000000ff",
            )
            .unwrap();
        },
    );
}

#[test]
fn only_the_leader_judges_and_a_follower_says_so() {
    let more = "judgment per-minute=6 daily=500\njudgment-provider kind=\"anthropic\" url=\"https://model.example\" model=\"m\" key-file=\"k.key\"\n";
    let t = two_with(more);
    t.a.cluster().unwrap().start().unwrap();
    let on_a = sign_in(&t.a, "cleo");
    let on_b = sign_in(&t.b, "cleo");
    let lead = send(&t.a, &on_a, "GET", "judgments", json!({}));
    assert_eq!(lead.status, 200);
    assert!(lead.body["limits"].is_object());
    assert!(lead.body.get("leader").is_none());
    let follow = send(&t.b, &on_b, "GET", "judgments", json!({}));
    assert_eq!(follow.body["leader"], false);
    assert_eq!(follow.body["judgments"], json!([]));
    assert!(follow.body["limits"].is_null());
}

#[test]
fn a_refused_attempt_does_not_take_the_exclusive_lock() {
    use std::time::{Duration, Instant};
    let t = two();
    let ip = "10.1.2.3".parse().unwrap();
    // Six wrong passwords make the pause.
    for _ in 0..6 {
        let _ = t.a.attempts.attempt("ada", ip, now());
    }
    assert!(t.a.attempts.attempt("ada", ip, now()).is_err());
    // Somebody holds the lock of the table. A refusal still answers at once.
    let lock = t.dir.path().join("admin/cluster/attempts.lock");
    let _held = crate::cluster::lock_file(&lock, true, Duration::from_secs(1)).unwrap();
    let started = Instant::now();
    let wait = t.b.attempts.attempt("ada", ip, now()).err().unwrap();
    assert!(wait > 0 && wait < 900 + 1);
    assert!(started.elapsed() < Duration::from_secs(2));
}

#[test]
fn an_access_token_reaches_no_account_group_or_member() {
    let t = two();
    let root = sign_in(&t.a, "root");
    for scope in ["read", "write"] {
        let grant = json!({"name": "ci", "expires": now() + 3600, "scope": scope});
        let made = send(&t.a, &root, "POST", "tokens", grant);
        assert_eq!(made.status, 201);
        let key = made.body["token"].as_str().unwrap().to_owned();
        let with = |path: &str| {
            let mut r = request("GET", path, json!({}));
            r.authorization = Some(format!("Bearer {key}"));
            r.origin = None;
            t.a.handle(&r).status
        };
        for path in ["accounts", "groups", "groups/x", "members", "members/ada"] {
            assert_eq!(with(path), 403, "{scope} {path}");
        }
        assert_eq!(with("roles"), 200);
    }
}

fn audit(api: &Api, who: &Who) -> Vec<Value> {
    let reply = send(api, who, "GET", "audit", json!({}));
    assert_eq!(reply.status, 200);
    reply.body["entries"].as_array().unwrap().clone()
}

#[test]
fn an_oversized_name_cannot_blind_the_audit_view() {
    let t = two();
    let root = sign_in(&t.a, "root");
    let before = audit(&t.a, &root).len();
    assert!(before > 0);
    let long = "n".repeat(900_000);
    for path in ["accounts", "members"] {
        let body = json!({"password": "wrong-password-xx", "name": long, "roles": ["viewer"],
            "new_password": PASSWORD});
        let reply = send(&t.a, &root, "POST", path, body);
        assert!(
            reply.status == 422 || reply.status == 404,
            "{}",
            reply.status
        );
    }
    let log = fs::read_to_string(t.dir.path().join("admin/audit.jsonl")).unwrap();
    assert!(log.len() < 64 * 1024, "nothing of the name was written");
    assert_eq!(audit(&t.a, &root).len(), before);
}

#[test]
fn the_old_account_paths_use_the_member_functions() {
    let t = two();
    let root = sign_in(&t.a, "root");
    t.a.remotes.seen("alice", &[Role::Viewer], &[]).unwrap();
    let taken = json!({"password": PASSWORD, "name": "alice", "roles": ["viewer"], "new_password": PASSWORD});
    assert_eq!(send(&t.a, &root, "POST", "accounts", taken).status, 409);
    let reset = json!({"password": PASSWORD, "new_password": "another-password-9"});
    assert_eq!(
        send(&t.a, &root, "POST", "accounts/cleo/password", reset).status,
        200
    );
    assert!(t.a.accounts.find("cleo").unwrap().unwrap().must_change);
    let log = fs::read_to_string(t.dir.path().join("admin/audit.jsonl")).unwrap();
    assert!(log.contains("\"member-reset-password\""));
}

#[test]
fn a_write_of_the_accounts_file_waits_for_the_lock_of_the_other_process() {
    use std::time::Duration;
    let t = two();
    let lock = t.dir.path().join("admin/accounts.lock");
    let held = crate::cluster::lock_file(&lock, true, Duration::from_secs(1)).unwrap();
    let finished = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            t.b.accounts.signed_in("cleo");
            finished.store(true, std::sync::atomic::Ordering::SeqCst);
        });
        std::thread::sleep(Duration::from_millis(300));
        assert!(!finished.load(std::sync::atomic::Ordering::SeqCst));
        // A change by the other process while the sign-in waits.
        drop(held);
    });
    assert!(finished.load(std::sync::atomic::Ordering::SeqCst));
    assert!(t.a.accounts.find("cleo").unwrap().unwrap().last_sign_in > 0);
}

#[test]
fn a_caller_who_lost_authority_while_the_proof_ran_does_not_finish_the_change() {
    let t = two();
    t.a.accounts.set("boss", &[Role::Admin], PASSWORD).unwrap();
    let boss = sign_in(&t.a, "boss");
    let mut asked = request("GET", "session", json!({}));
    asked.cookie = boss.cookie.clone();
    let caller = t.a.caller(&asked, asked.peer.unwrap()).unwrap();
    assert!(t.a.proves(&caller, PASSWORD).unwrap());
    // Another admin demotes the caller (a new credential) in the meantime.
    t.a.accounts
        .edit("boss", |a| {
            a.roles = vec![Role::Viewer];
            a.credential = "new".into();
            Ok(())
        })
        .unwrap();
    let late = t.a.proves(&caller, PASSWORD).err().unwrap();
    assert_eq!(late.status, 401);
}

#[test]
fn a_refused_guard_leaves_an_entry_that_says_so() {
    let t = two();
    let root = sign_in(&t.a, "root");
    let mut asked = request("GET", "session", json!({}));
    asked.cookie = root.cookie.clone();
    let caller = t.a.caller(&asked, asked.peer.unwrap()).unwrap();
    // What a guard that refuses after the entry of intent answers: the
    // wrapper of every member change notes it.
    t.a.write(&caller, "member-disable", "cleo", "").unwrap();
    t.a.refused_after(
        &caller,
        "member-disable",
        "cleo",
        &Reply::error(409, "last"),
    );
    let log = audit(&t.a, &root);
    assert_eq!(log[0]["action"], "change-refused");
    assert_eq!(log[0]["detail"], "member-disable: last");
    assert_eq!(log[1]["action"], "member-disable");
}

#[test]
fn every_refusal_after_an_entry_of_intent_leaves_a_second_entry() {
    let t = single();
    let root = sign_in(&t.a, "root");
    // The lock of the accounts file and the file of the groups cannot be
    // used: every change that comes after its entry of intent fails.
    let lock = t.dir.path().join("admin/accounts.lock");
    fs::remove_file(&lock).unwrap();
    fs::create_dir(&lock).unwrap();
    let body = json!({"password": PASSWORD, "name": "newbie", "roles": ["viewer"], "new_password": PASSWORD});
    let tries = [
        ("members", body, "member-create"),
        (
            "members/cleo/reset-password",
            json!({"password": PASSWORD, "new_password": "another-password-9"}),
            "member-reset-password",
        ),
        (
            "members/cleo/roles",
            json!({"password": PASSWORD, "roles": ["editor"]}),
            "member-roles",
        ),
        ("members/cleo/disable", password(), "member-disable"),
        (
            "members/cleo/profile",
            json!({"password": PASSWORD, "note": "n"}),
            "member-profile",
        ),
        (
            "groups",
            json!({"password": PASSWORD, "name": "ops", "permissions": ["propose"]}),
            "group-create",
        ),
    ];
    for (path, body, intent) in tries {
        if path == "groups" {
            // The groups can be read, but the file cannot be replaced.
            let file = t.dir.path().join("admin/groups.json");
            fs::write(&file, "[]").unwrap();
            fs::remove_file(&file).unwrap();
            fs::create_dir(&file).unwrap();
            // A directory cannot be listed as groups: put the list where
            // it can be read and make the pending file impossible.
            fs::remove_dir(&file).unwrap();
            fs::write(&file, "[]").unwrap();
            fs::create_dir(t.dir.path().join("admin/.groups.json.pending")).unwrap();
        }
        let before = audit(&t.a, &root).len();
        let reply = send(&t.a, &root, "POST", path, body);
        assert!(reply.status >= 400, "{path}: {}", reply.status);
        let log = audit(&t.a, &root);
        assert_eq!(log.len(), before + 2, "{path}");
        assert_eq!(log[0]["action"], "change-refused", "{path}");
        assert!(
            log[0]["detail"].as_str().unwrap().contains(intent)
                || log[0]["detail"]
                    .as_str()
                    .unwrap()
                    .starts_with(path.rsplit('/').next().unwrap()),
            "{path}: {}",
            log[0]
        );
        assert_eq!(log[1]["action"], intent, "{path}");
    }
}

#[test]
fn the_catalog_and_the_list_do_not_show_a_path_of_a_secret_or_of_the_state() {
    let t = two();
    let root = sign_in(&t.a, "root");
    let state = t.dir.path().to_str().unwrap();
    for path in ["settings/catalog", "settings", "settings/export"] {
        let reply = send(&t.a, &root, "GET", path, json!({}));
        assert_eq!(reply.status, 200, "{path}");
        assert!(!reply.body.to_string().contains(state), "{path}");
    }
}

#[test]
fn a_token_of_an_account_that_must_change_its_password_does_nothing() {
    let t = two();
    let root = sign_in(&t.a, "root");
    let grant = json!({"name": "ci", "expires": now() + 3600, "scope": "read"});
    let key = send(&t.a, &root, "POST", "tokens", grant).body["token"]
        .as_str()
        .unwrap()
        .to_owned();
    let with = |api: &Api| {
        let mut r = request("GET", "roles", json!({}));
        r.authorization = Some(format!("Bearer {key}"));
        r.origin = None;
        api.handle(&r).status
    };
    assert_eq!(with(&t.a), 200);
    t.a.accounts
        .edit("root", |a| {
            a.must_change = true;
            Ok(())
        })
        .unwrap();
    assert_eq!(with(&t.a), 403);
}

#[test]
fn a_group_name_that_no_group_holds_cannot_return_with_a_later_group() {
    let t = two();
    let root = sign_in(&t.a, "root");
    // An account still holds a name of a group that does not exist.
    t.a.accounts
        .set_groups("cleo", &["ops".to_owned()])
        .unwrap();
    let made = json!({"password": PASSWORD, "name": "ops", "permissions": ["propose"]});
    assert_eq!(send(&t.a, &root, "POST", "groups", made).status, 200);
    assert!(
        t.a.accounts
            .find("cleo")
            .unwrap()
            .unwrap()
            .groups
            .is_empty()
    );
}

#[test]
fn the_contact_of_a_provider_sign_in_is_for_those_who_manage_accounts() {
    let t = two();
    let peer = Some("10.9.8.7".parse().unwrap());
    let detail = "groups ops";
    let private = crate::journal::Private {
        contact: Some("zed@example.com"),
        subject: Some("zed@example.com"),
    };
    t.a.journal
        .write_with("oidc:ab", peer, "sign-in", "", detail, private)
        .unwrap();
    let (root, cleo) = (sign_in(&t.a, "root"), sign_in(&t.a, "cleo"));
    let all = audit(&t.a, &root);
    let line = all.iter().find(|e| e["who"] == "oidc:ab").unwrap();
    assert_eq!(line["contact"], "zed@example.com");
    assert_eq!(line["subject"], "zed@example.com");
    assert_eq!(line["peer"], "10.9.8.7");
    let others = audit(&t.a, &cleo);
    let line = others.iter().find(|e| e["who"] == "oidc:ab").unwrap();
    assert!(line.get("contact").is_none());
    assert!(line.get("subject").is_none());
    assert_eq!(line["detail"], detail);
    assert!(!others.iter().any(|e| e.to_string().contains("example.com")));
}

#[test]
fn a_token_sees_no_address_and_no_contact_in_the_audit_log() {
    let t = two();
    let peer = Some("10.9.8.7".parse().unwrap());
    t.a.journal
        .write_with(
            "oidc:ab",
            peer,
            "sign-in",
            "",
            "",
            crate::journal::Private {
                contact: Some("zed@example.com"),
                subject: Some("zed@example.com"),
            },
        )
        .unwrap();
    let root = sign_in(&t.a, "root");
    let grant = json!({"name": "ci", "expires": now() + 3600, "scope": "read"});
    let key = send(&t.a, &root, "POST", "tokens", grant).body["token"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut r = request("GET", "audit", json!({}));
    r.authorization = Some(format!("Bearer {key}"));
    r.origin = None;
    let reply = t.a.handle(&r);
    assert_eq!(reply.status, 200);
    let text = reply.body.to_string();
    assert!(
        !text.contains("example.com") && !text.contains("10.9.8.7"),
        "{text}"
    );
    assert!(text.contains("oidc:ab"), "who did what is still shown");
    // A session of the same admin still sees them.
    let all = audit(&t.a, &root);
    assert!(all.iter().any(|e| e["contact"] == "zed@example.com"));
}

#[test]
fn a_subject_that_holds_the_words_of_the_old_format_cannot_leak_a_contact() {
    use std::io::Write;
    let t = two();
    let subject = "x\", contact \"evil";
    let detail = format!(
        "claimed subject {subject:?}, contact {:?}",
        "real@example.com"
    );
    let line = json!({"time": 1, "who": "oidc:old", "action": "sign-in", "detail": detail});
    let mut raw = fs::OpenOptions::new()
        .append(true)
        .open(t.dir.path().join("admin/audit.jsonl"))
        .unwrap();
    writeln!(raw, "{line}").unwrap();
    let cleo = sign_in(&t.a, "cleo");
    let text = audit(&t.a, &cleo)
        .iter()
        .map(Value::to_string)
        .collect::<String>();
    assert!(!text.contains("real@example.com"), "{text}");
}

#[test]
fn adding_an_account_to_a_group_and_removing_the_group_never_leave_a_dangling_name() {
    use crate::accounts::Permission;
    let t = single();
    let root = sign_in(&t.a, "root");
    let mut refused = 0;
    for round in 0..10 {
        let group = format!("g{round}");
        t.a.groups.set(&group, &[Permission::Notify]).unwrap();
        t.a.accounts.set_groups("cleo", &[]).unwrap();
        let add_path = format!("groups/{group}/members/add");
        let remove_path = format!("groups/{group}/remove");
        let (added, removed) = std::thread::scope(|scope| {
            let add = scope.spawn(|| {
                let body = json!({"password": PASSWORD, "names": ["cleo"]});
                send(&t.a, &root, "POST", &add_path, body).status
            });
            let remove = scope.spawn(|| send(&t.a, &root, "POST", &remove_path, password()).status);
            (add.join().unwrap(), remove.join().unwrap())
        });
        let exists = t.a.groups.list().unwrap().iter().any(|g| g.name == group);
        let held = t.a.accounts.find("cleo").unwrap().unwrap().groups;
        assert!(
            exists || !held.contains(&group),
            "round {round}: {added} {removed}"
        );
        refused += usize::from(added != 200) + usize::from(removed != 200);
    }
    assert!(refused > 0, "one of the two lost the race every round");
}

fn identity() -> crate::oidc::Identity {
    (
        "oidc:new".into(),
        vec![Role::Viewer],
        Vec::new(),
        "s".into(),
        "c@example.com".into(),
    )
}

#[test]
fn the_return_of_a_provider_sign_in_waits_for_the_change_lock_and_fails_closed() {
    use std::time::Duration;
    let t = two();
    let peer = "10.0.0.9".parse().unwrap();
    let lock = t.dir.path().join("admin/cluster/write.lock");
    let held = crate::cluster::lock_file(&lock, true, Duration::from_secs(1)).unwrap();
    // It does not get through while another process holds the lock...
    let early =
        t.a.finish_sign_in(identity(), peer, Some(Duration::from_millis(300)));
    assert!(
        early.is_err(),
        "a lock that cannot be had refuses the sign-in"
    );
    assert!(t.a.remotes.find("oidc:new").unwrap().is_none());
    // ...and goes on when the lock comes free.
    let cookie = std::thread::scope(|scope| {
        let waiting = scope.spawn(|| t.a.finish_sign_in(identity(), peer, None));
        std::thread::sleep(Duration::from_millis(400));
        assert!(!waiting.is_finished());
        drop(held);
        waiting.join().unwrap()
    });
    assert!(cookie.unwrap().contains("Max-Age=1800"));
    assert!(t.a.remotes.find("oidc:new").unwrap().is_some());
}

/// Two processes with model judgment set up, a key file and a listener that
/// counts the connections that a provider call makes.
fn judged() -> (Two, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
    use std::os::unix::fs::PermissionsExt;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let count = Arc::new(AtomicUsize::new(0));
    let seen = count.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            drop(stream);
            seen.fetch_add(1, Ordering::SeqCst);
        }
    });
    let dir = tempfile::tempdir().unwrap();
    let key = dir.path().join("k.key");
    fs::write(&key, "sk-synthetic\n").unwrap();
    fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
    let more = format!(
        "webhook-private #true\njudgment per-minute=6 daily=500 timeout-ms=1000\njudgment-provider kind=\"anthropic\" url=\"https://127.0.0.1:{port}\" model=\"m\" key-file=\"{}\"\n",
        key.display()
    );
    let mut t = two_with(&more);
    // Keep the key file alive as long as the processes.
    t.dir = {
        std::mem::forget(dir);
        t.dir
    };
    (t, count)
}

fn event(id: u64) -> Value {
    json!({"decision": "block", "timestamp": now(), "request_id": id, "status": 403,
        "method": "GET", "route": "app", "reasons": ["RULE_X"], "matched": []})
}

#[test]
fn a_judge_that_does_not_lead_collects_nothing_and_calls_nobody() {
    use std::sync::atomic::Ordering;
    let (t, calls) = judged();
    let follower = t.b.judge.as_ref().unwrap();
    let mut led = false;
    follower.tick(5, || vec![event(1)], &mut led);
    std::thread::sleep(std::time::Duration::from_millis(300));
    assert_eq!(follower.queued(), 0);
    assert_eq!(follower.window(), 0);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    // An item that is queued stays queued when the fence is not there.
    follower.collect(&[event(2)]);
    follower.work_once();
    assert_eq!(follower.queued(), 1, "the item was not taken");
    assert_eq!(follower.window(), 0);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    // The leader does the same events and calls the provider.
    t.a.cluster().unwrap().start().unwrap();
    let leader = t.a.judge.as_ref().unwrap();
    let mut led = false;
    leader.tick(5, || vec![event(3)], &mut led);
    std::thread::sleep(std::time::Duration::from_millis(500));
    assert!(leader.window() >= 1, "the leader calls: {}", leader.view());
}

#[test]
fn a_new_leader_carries_the_window_of_the_minute() {
    let (t, _calls) = judged();
    t.a.cluster().unwrap().start().unwrap();
    let judge = t.a.judge.as_ref().unwrap();
    let budget = t.dir.path().join("admin/judgment-budget.json");
    let recent: Vec<u64> = vec![now() - 10; 6];
    let saved = json!({"day": now() / 86400, "calls": 6, "recent": recent});
    fs::write(&budget, saved.to_string()).unwrap();
    judge.load_for_test();
    assert_eq!(
        judge.window(),
        6,
        "the six calls of the last minute are carried over"
    );
    // The limit of the minute holds: nothing is called.
    judge.collect(&[event(9)]);
    judge.work_once();
    assert_eq!(judge.window(), 6);
    assert_eq!(judge.queued(), 1);
}

#[test]
fn a_judge_whose_budget_cannot_be_written_stops_calling_and_says_so() {
    let (t, _calls) = judged();
    t.a.cluster().unwrap().start().unwrap();
    let judge = t.a.judge.as_ref().unwrap();
    let budget = t.dir.path().join("admin/judgment-budget.json");
    let _ = fs::remove_file(&budget);
    fs::create_dir(&budget).unwrap();
    assert_eq!(judge.view()["budget_writable"], true);
    judge.collect(&[event(9)]);
    judge.work_once();
    let after = judge.view();
    assert_eq!(after["budget_writable"], false);
    assert_eq!(after["limits"]["used_today"], 0);
    assert_eq!(judge.window(), 0);
    // Writable again: the next call goes through and the flag clears.
    fs::remove_dir(&budget).unwrap();
    judge.collect(&[event(10)]);
    judge.work_once();
    assert_eq!(judge.view()["budget_writable"], true);
    assert!(judge.window() >= 1);
}

#[test]
fn a_start_removes_only_the_stale_pending_key_files_of_the_cluster_directory() {
    use std::time::{Duration, SystemTime};
    let dir = tempfile::tempdir().unwrap();
    let cluster = dir.path().join("cluster");
    fs::create_dir_all(&cluster).unwrap();
    let old = SystemTime::now() - Duration::from_secs(600);
    let make = |path: &std::path::Path, aged: bool| {
        fs::write(path, "x").unwrap();
        if aged {
            fs::File::options()
                .write(true)
                .open(path)
                .unwrap()
                .set_modified(old)
                .unwrap();
        }
    };
    make(&cluster.join(".key.ab12.pending"), true);
    make(&cluster.join(".key.cd34.pending"), false);
    make(&cluster.join(".key.not-hex.pending"), true);
    make(&cluster.join("key.ab12.pending"), true);
    make(&dir.path().join(".key.ab12.pending"), true);
    crate::cluster::Cluster::open(dir.path(), "127.0.0.1:0".parse().unwrap()).unwrap();
    assert!(
        !cluster.join(".key.ab12.pending").exists(),
        "stale: removed"
    );
    assert!(cluster.join(".key.cd34.pending").exists(), "fresh: kept");
    assert!(
        cluster.join(".key.not-hex.pending").exists(),
        "other pattern: kept"
    );
    assert!(
        cluster.join("key.ab12.pending").exists(),
        "other pattern: kept"
    );
    assert!(
        dir.path().join(".key.ab12.pending").exists(),
        "outside the cluster: kept"
    );
}

#[test]
fn removing_a_group_ends_the_sessions_of_identities_of_the_provider_that_hold_it() {
    let t = single();
    let root = sign_in(&t.a, "root");
    let made = json!({"password": PASSWORD, "name": "ops", "permissions": ["propose"]});
    assert_eq!(send(&t.a, &root, "POST", "groups", made).status, 200);
    let started = |groups: Vec<String>| {
        t.a.sessions
            .create("oidc:x", "", Some(vec![Role::Viewer]), groups, None, now())
            .unwrap()
            .token
    };
    let holder = started(vec!["ops".into()]);
    let other = started(vec!["else".into()]);
    assert!(t.a.sessions.find(&holder, now(), false).is_some());
    let gone = send(&t.a, &root, "POST", "groups/ops/remove", password());
    assert_eq!(gone.status, 200, "{}", gone.body);
    assert!(
        t.a.sessions.find(&holder, now(), false).is_none(),
        "the holder is signed out"
    );
    assert!(
        t.a.sessions.find(&other, now(), false).is_some(),
        "another group is kept"
    );
}

fn held_lock(t: &Two) -> fs::File {
    let lock = t.dir.path().join("admin/cluster/write.lock");
    crate::cluster::lock_file(&lock, true, std::time::Duration::from_secs(1)).unwrap()
}

#[test]
fn a_viewer_that_loops_the_routes_that_need_no_permission_never_takes_the_lock() {
    use std::time::{Duration, Instant};
    let t = two();
    let ada = sign_in(&t.a, "ada");
    let cleo = sign_in(&t.a, "cleo");
    let made = t.a.handle(&proposal(&ada));
    assert_eq!(made.status, 201, "{}", made.body);
    let _held = held_lock(&t);
    let started = Instant::now();
    let tries = [
        (
            "POST",
            "password",
            json!({"current": "x", "new": "short"}),
            422,
        ),
        ("POST", "tokens", json!({"name": "", "expires": 1}), 422),
        ("DELETE", "tokens/deadbeef", json!({}), 404),
        ("DELETE", "sessions/deadbeef", json!({}), 404),
        ("POST", "proposals/99/withdraw", json!({}), 404),
        ("POST", "proposals/1/withdraw", json!({}), 403),
    ];
    for _ in 0..8 {
        for (method, path, body, status) in &tries {
            let reply = send(&t.a, &cleo, method, path, body.clone());
            assert_eq!(reply.status, *status, "{method} {path}: {}", reply.body);
        }
    }
    assert!(started.elapsed() < Duration::from_secs(5));
}

#[test]
fn the_61st_change_of_a_minute_is_refused_with_retry_after_and_without_the_lock() {
    let t = two();
    let cleo = sign_in(&t.a, "cleo");
    let bad = json!({"current": "x", "new": "short"});
    for round in 0..60 {
        let reply = send(&t.a, &cleo, "POST", "password", bad.clone());
        assert_eq!(reply.status, 422, "round {round}");
    }
    let _held = held_lock(&t);
    let started = std::time::Instant::now();
    let reply = send(&t.a, &cleo, "POST", "password", bad.clone());
    assert_eq!(reply.status, 429, "{}", reply.body);
    assert!(reply.retry_after.is_some_and(|s| (1..=60).contains(&s)));
    assert!(started.elapsed() < std::time::Duration::from_secs(5));
    // Another caller has a count of its own, and a read is not counted.
    let ada = sign_in(&t.a, "ada");
    assert_eq!(send(&t.a, &ada, "POST", "password", bad).status, 422);
    assert_eq!(send(&t.a, &cleo, "GET", "versions", json!({})).status, 200);
}

#[test]
fn the_tokens_and_the_sessions_of_one_account_share_one_count_of_changes() {
    let t = two();
    let ada = sign_in(&t.a, "ada");
    let mut keys = Vec::new();
    for name in ["one", "two", "three"] {
        let grant = json!({"name": name, "expires": now() + 3600, "scope": "write"});
        let reply = send(&t.a, &ada, "POST", "tokens", grant);
        keys.push(reply.body["token"].as_str().unwrap().to_owned());
    }
    // Three changes so far. The tokens take turns until the count is full.
    let by_token = |key: &str| {
        let mut r = request("POST", "proposals", json!({"base": 1}));
        r.authorization = Some(format!("Bearer {key}"));
        r.origin = None;
        t.a.handle(&r)
    };
    for round in 0..57 {
        let reply = by_token(&keys[round % 3]);
        assert_ne!(reply.status, 429, "round {round}: {}", reply.body);
    }
    for key in &keys {
        assert_eq!(by_token(key).status, 429);
    }
    // The session of the same account is over the count too.
    let bad = json!({"current": "x", "new": "short"});
    assert_eq!(
        send(&t.a, &ada, "POST", "password", bad.clone()).status,
        429
    );
    // Another account is not touched.
    let cleo = sign_in(&t.a, "cleo");
    assert_eq!(send(&t.a, &cleo, "POST", "password", bad).status, 422);
}

#[test]
fn without_shared_state_the_changes_of_a_minute_are_not_limited() {
    let t = single();
    let cleo = sign_in(&t.a, "cleo");
    let bad = json!({"current": "x", "new": "short"});
    for round in 0..70 {
        let reply = send(&t.a, &cleo, "POST", "password", bad.clone());
        assert_eq!(reply.status, 422, "round {round}");
    }
}

#[test]
fn sixty_changes_of_a_token_in_a_minute_in_shared_mode_all_pass() {
    let t = two();
    let ada = sign_in(&t.a, "ada");
    let grant = json!({"name": "ci", "expires": now() + 3600, "scope": "write"});
    let key = send(&t.a, &ada, "POST", "tokens", grant).body["token"]
        .as_str()
        .unwrap()
        .to_owned();
    for round in 0..59 {
        let mut r = request("POST", "proposals", json!({"base": 1}));
        r.authorization = Some(format!("Bearer {key}"));
        r.origin = None;
        let reply = t.a.handle(&r);
        assert_ne!(reply.status, 429, "round {round}: {}", reply.body);
        assert_ne!(reply.status, 401, "round {round}: {}", reply.body);
    }
}

#[test]
fn a_group_that_goes_before_the_session_exists_is_not_held_by_the_session() {
    use crate::accounts::Permission;
    let t = single();
    t.a.groups.set("ops", &[Permission::Notify]).unwrap();
    let who = (
        "oidc:g".to_owned(),
        vec![Role::Viewer],
        vec!["ops".to_owned()],
        "s".to_owned(),
        String::new(),
    );
    // The provider answered, then the group went before the session came.
    t.a.groups.remove("ops").unwrap();
    let cookie =
        t.a.finish_sign_in(who, "10.0.0.1".parse().unwrap(), None)
            .unwrap();
    let token = cookie
        .split(';')
        .next()
        .unwrap()
        .split_once('=')
        .unwrap()
        .1
        .to_owned();
    let found = t.a.sessions.find(&token, now(), false).unwrap();
    assert!(found.groups.is_empty(), "{:?}", found.groups);
    // An identity with nothing left is refused.
    t.a.groups.set("ops", &[Permission::Notify]).unwrap();
    let only = (
        "oidc:h".to_owned(),
        vec![],
        vec!["ops".to_owned()],
        "s".to_owned(),
        String::new(),
    );
    t.a.groups.remove("ops").unwrap();
    assert!(
        t.a.finish_sign_in(only, "10.0.0.1".parse().unwrap(), None)
            .is_err()
    );
}

#[test]
fn a_token_and_a_session_without_the_accounts_permission_see_no_subject() {
    let t = two();
    let private = crate::journal::Private {
        contact: None,
        subject: Some("zed@example.com"),
    };
    t.a.journal
        .write_with("oidc:ab", None, "sign-in", "", "", private)
        .unwrap();
    let (root, cleo) = (sign_in(&t.a, "root"), sign_in(&t.a, "cleo"));
    let seen = |who: &Who| {
        audit(&t.a, who)
            .iter()
            .map(Value::to_string)
            .collect::<String>()
    };
    assert!(seen(&root).contains("zed@example.com"));
    assert!(!seen(&cleo).contains("zed@example.com"));
    let grant = json!({"name": "ci", "expires": now() + 3600, "scope": "read"});
    let key = send(&t.a, &root, "POST", "tokens", grant).body["token"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut r = request("GET", "audit", json!({}));
    r.authorization = Some(format!("Bearer {key}"));
    r.origin = None;
    assert!(!t.a.handle(&r).body.to_string().contains("zed@example.com"));
}

#[test]
fn an_approval_whose_proposal_cannot_be_marked_says_so_and_does_not_say_refused() {
    let t = single();
    t.a.accounts.set("bo", &[Role::Approver], PASSWORD).unwrap();
    let ada = sign_in(&t.a, "ada");
    let bo = sign_in(&t.a, "bo");
    let made = t.a.handle(&proposal(&ada));
    assert_eq!(made.status, 201, "{}", made.body);
    // The file of the proposal cannot be replaced.
    fs::create_dir(t.dir.path().join("admin/proposals/.00000001.json.pending")).unwrap();
    let reply = send(&t.a, &bo, "POST", "proposals/1/approve", json!({}));
    assert_eq!(reply.status, 409, "{}", reply.body);
    assert!(reply.body["error"].as_str().unwrap().contains("active"));
    let log = audit(&t.a, &bo);
    assert!(
        log.iter().any(|e| e["action"] == "approve-incomplete"
            && e["detail"]
                .as_str()
                .unwrap()
                .contains("version 2 is active")),
        "{log:?}"
    );
    assert!(!log.iter().any(|e| e["action"] == "change-refused"));
}

#[test]
fn a_budget_file_that_cannot_be_written_keeps_the_queue() {
    let (t, _calls) = judged();
    t.a.cluster().unwrap().start().unwrap();
    let judge = t.a.judge.as_ref().unwrap();
    let budget = t.dir.path().join("admin/judgment-budget.json");
    let _ = fs::remove_file(&budget);
    fs::create_dir(&budget).unwrap();
    for id in 1..=3 {
        judge.collect(&[event(id)]);
    }
    assert_eq!(judge.queued(), 3);
    judge.work_once();
    assert_eq!(judge.view()["budget_writable"], false);
    assert_eq!(judge.queued(), 3, "nothing was drained as skipped");
    assert_eq!(judge.view()["counts"]["not_judged"]["budget"], Value::Null);
}
