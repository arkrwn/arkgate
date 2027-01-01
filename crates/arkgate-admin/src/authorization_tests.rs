//! Who reaches the endpoints and the MCP tools of the night build: no
//! session, a viewer, an editor, an admin, a token of each, a disabled
//! account and an account that has to choose a password. Test only.
use super::*;
use std::fs;

const PASSWORD: &str = "synthetic-password-1";
const FIRST: &str = "schema-version 1\nroute \"app\" {\n    match path-prefix=\"/\"\n    upstream \"app\"\n    on-engine-error \"fail-closed\"\n}\n";
const WRONG: &str = "The name or the password is wrong.";

struct Setup {
    _dir: tempfile::TempDir,
    api: Api,
}

struct Person {
    cookie: String,
    csrf: String,
}

fn setup() -> Setup {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("policy.kdl"), FIRST).unwrap();
    fs::create_dir(dir.path().join("files")).unwrap();
    let text = "state \"admin\"\nstore \"store\"\nfiles \"files\"\ninitial \"policy.kdl\"\nbind \"127.0.0.1:443\"\n";
    fs::write(dir.path().join("admin.kdl"), text).unwrap();
    let config = Config::load(&dir.path().join("admin.kdl")).unwrap();
    let api = Api::open(&config, Fleet::new(&[])).unwrap();
    let set = |name, roles: &[Role]| api.accounts.set(name, roles, PASSWORD).unwrap();
    set("root", &[Role::Admin]);
    set("root2", &[Role::Admin]);
    set("ada", &[Role::Editor, Role::Approver]);
    set("cleo", &[Role::Viewer]);
    Setup { _dir: dir, api }
}

fn request(method: &str, path: &str, body: Vec<u8>) -> Request {
    Request {
        method: method.into(),
        path: format!("/api/v1/{path}"),
        peer: Some("127.0.0.1".parse().unwrap()),
        host: "localhost".into(),
        origin: Some("https://localhost".into()),
        content_type: "application/json".into(),
        body,
        ..Request::default()
    }
}

impl Setup {
    fn sign_in(&self, name: &str) -> Person {
        let body = json!({"name": name, "password": PASSWORD});
        let reply = self
            .api
            .handle(&request("POST", "session", body.to_string().into_bytes()));
        assert_eq!(reply.status, 200, "{name}: {}", reply.body);
        let cookie = reply.cookie.unwrap();
        Person {
            cookie: cookie.split(';').next().unwrap().into(),
            csrf: reply.body["csrf"].as_str().unwrap().into(),
        }
    }

    fn raw(&self, who: &Person, method: &str, path: &str, body: &[u8]) -> Reply {
        let mut request = request(method, path, body.to_vec());
        request.cookie = who.cookie.clone();
        request.csrf = who.csrf.clone();
        self.api.handle(&request)
    }

    fn send(&self, who: &Person, method: &str, path: &str, body: Value) -> Reply {
        self.raw(who, method, path, body.to_string().as_bytes())
    }

    /// A token of the person, with the scope.
    fn token(&self, who: &Person, scope: &str) -> String {
        let grant = json!({"scope": scope, "name": "client", "expires": now() + 600});
        let reply = self.send(who, "POST", "tokens", grant);
        assert_eq!(reply.status, 201, "{}", reply.body);
        reply.body["token"].as_str().unwrap().to_owned()
    }

    fn with_token(&self, token: &str, method: &str, path: &str, body: Value) -> Reply {
        let mut request = request(method, path, body.to_string().into_bytes());
        request.origin = None;
        request.authorization = Some(format!("Bearer {token}"));
        self.api.handle(&request)
    }

    fn mcp(&self, token: &str, call: &str, arguments: Value) -> Reply {
        let message = json!({"jsonrpc":"2.0","id":1,"method":"tools/call",
            "params":{"name":call,"arguments":arguments}});
        let mut request = request("POST", "mcp", message.to_string().into_bytes());
        request.origin = None;
        request.authorization = Some(format!("Bearer {token}"));
        self.api.mcp(request)
    }

    fn audit(&self) -> String {
        fs::read_to_string(self._dir.path().join("admin/audit.jsonl")).unwrap_or_default()
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Needs {
    Nothing,
    Propose,
    Settings,
    Accounts,
    Notify,
}

impl Needs {
    /// Whether an account with the roles of `name` holds it.
    fn held(self, name: &str) -> bool {
        match (self, name) {
            (Needs::Nothing, _) => true,
            (Needs::Propose, _) => name == "ada",
            (_, "root" | "root2") => true,
            _ => false,
        }
    }
}

/// Every endpoint of the night with the permission that its handler checks.
/// A write is sent with a body that is no JSON at all: the permission is
/// asked before the body is read, so a refused caller never reaches the
/// parser and an allowed one is told about the body and not about rights.
const NIGHT: &[(&str, &str, Needs)] = &[
    ("GET", "scores", Needs::Nothing),
    ("GET", "judgments", Needs::Nothing),
    ("GET", "roles", Needs::Nothing),
    ("GET", "packs", Needs::Nothing),
    ("GET", "domains", Needs::Nothing),
    ("GET", "domains/example.com", Needs::Nothing),
    ("POST", "map", Needs::Nothing),
    ("POST", "map/live", Needs::Nothing),
    ("POST", "flows/suggest", Needs::Propose),
    ("POST", "behavior/order", Needs::Propose),
    ("GET", "settings/catalog", Needs::Settings),
    ("GET", "settings/fleet", Needs::Settings),
    ("GET", "settings/export", Needs::Settings),
    ("GET", "settings", Needs::Settings),
    ("POST", "settings/history-days", Needs::Settings),
    ("GET", "accounts", Needs::Accounts),
    ("POST", "accounts", Needs::Accounts),
    ("POST", "accounts/ada/roles", Needs::Accounts),
    ("POST", "accounts/ada/password", Needs::Accounts),
    ("POST", "accounts/ada/remove", Needs::Accounts),
    ("GET", "members", Needs::Accounts),
    ("POST", "members", Needs::Accounts),
    ("GET", "members/ada", Needs::Accounts),
    ("POST", "members/ada/profile", Needs::Accounts),
    ("POST", "members/ada/disable", Needs::Accounts),
    ("POST", "members/ada/enable", Needs::Accounts),
    ("POST", "members/ada/force-change", Needs::Accounts),
    ("POST", "members/ada/reset-password", Needs::Accounts),
    ("POST", "members/ada/roles", Needs::Accounts),
    ("POST", "members/ada/remove", Needs::Accounts),
    ("POST", "members/ada/end-sessions", Needs::Accounts),
    ("POST", "members/ada/revoke-token", Needs::Accounts),
    ("GET", "groups", Needs::Accounts),
    ("POST", "groups", Needs::Accounts),
    ("GET", "groups/oncall", Needs::Accounts),
    ("POST", "groups/oncall/change", Needs::Accounts),
    ("POST", "groups/oncall/remove", Needs::Accounts),
    ("POST", "groups/oncall/members/add", Needs::Accounts),
    ("POST", "groups/oncall/members/remove", Needs::Accounts),
    ("GET", "webhooks", Needs::Notify),
    ("POST", "webhooks", Needs::Notify),
    ("POST", "alerts", Needs::Notify),
];

fn refused(status: u16) -> bool {
    matches!(status, 401 | 403)
}

#[test]
fn no_session_and_no_cookie_reach_none_of_the_new_endpoints() {
    let s = setup();
    for &(method, path, _) in NIGHT {
        for cookie in [String::new(), format!("{COOKIE}={}", "0".repeat(64))] {
            let mut plain = request(method, path, b"{".to_vec());
            plain.cookie = cookie;
            let reply = s.api.handle(&plain);
            assert_eq!(reply.status, 401, "{method} {path}");
            assert!(!reply.body.to_string().contains("ada"), "{method} {path}");
        }
    }
}

#[test]
fn a_session_reaches_only_what_its_permission_holds() {
    let s = setup();
    for name in ["root", "ada", "cleo"] {
        let person = s.sign_in(name);
        for &(method, path, needs) in NIGHT {
            let reply = s.raw(&person, method, path, b"{");
            if needs.held(name) {
                assert!(
                    !refused(reply.status),
                    "{name} {method} {path}: {}",
                    reply.body
                );
            } else {
                assert_eq!(reply.status, 403, "{name} {method} {path}: {}", reply.body);
                // The refusal is one line and carries no list.
                assert_eq!(reply.body.as_object().unwrap().len(), 1, "{}", reply.body);
            }
        }
    }
    // A refused read changed nothing and a refused write reached no file.
    assert!(!s.audit().contains("member-"));
}

#[test]
fn a_token_has_the_permissions_of_its_owner_and_only_the_routes_of_its_scope() {
    let s = setup();
    for owner in ["root", "ada", "cleo"] {
        let person = s.sign_in(owner);
        for scope in ["read", "write"] {
            let token = s.token(&person, scope);
            for &(method, path, needs) in NIGHT {
                let reply = s.with_token(&token, method, path, json!({}));
                let reachable = matches!(
                    (method, path),
                    (
                        "GET",
                        "scores" | "judgments" | "roles" | "domains" | "packs"
                    ) | ("GET", "domains/example.com")
                        | ("GET", "settings/catalog" | "settings/fleet")
                        | ("POST", "map" | "flows/suggest" | "behavior/order")
                );
                if !reachable {
                    // Not on the list of a token: the scope, whatever the account.
                    assert_eq!(reply.status, 403, "{owner} {scope} {method} {path}");
                    assert_eq!(
                        reply.body["error"], "Outside the access token scope.",
                        "{owner} {scope} {method} {path}"
                    );
                } else if needs.held(owner) {
                    assert!(
                        !refused(reply.status),
                        "{owner} {scope} {method} {path}: {}",
                        reply.body
                    );
                } else {
                    assert_eq!(reply.status, 403, "{owner} {scope} {method} {path}");
                    assert_ne!(reply.body["error"], "Outside the access token scope.");
                }
            }
        }
    }
    // One entry in a minute for each token that was turned away, not one for
    // each request.
    let denied = s.audit().matches("token-denied").count();
    assert!(denied > 0 && denied <= 6, "{denied}");
}

#[test]
fn a_read_token_cannot_write_and_a_token_never_reaches_a_password_a_session_or_a_proposal_decision()
{
    let s = setup();
    let root = s.sign_in("root");
    let read = s.token(&root, "read");
    for (method, path) in [
        ("POST", "proposals"),
        ("POST", "proposals/1/approve"),
        ("POST", "proposals/1/reject"),
        ("POST", "proposals/1/withdraw"),
        ("POST", "password"),
        ("GET", "session"),
        ("DELETE", "session"),
        ("GET", "sessions"),
        ("GET", "tokens"),
        ("POST", "tokens"),
        ("DELETE", "tokens/id"),
        ("GET", "no-such-thing"),
    ] {
        let reply = s.with_token(&read, method, path, json!({}));
        assert_eq!(reply.status, 403, "{method} {path}");
    }
    assert_eq!(s.with_token(&read, "GET", "audit", json!({})).status, 200);
}

#[test]
fn a_disabled_account_loses_its_session_and_its_token_and_enabling_does_not_bring_them_back() {
    let s = setup();
    let (root, victim) = (s.sign_in("root"), s.sign_in("root2"));
    let token = s.token(&victim, "read");
    assert_eq!(s.with_token(&token, "GET", "scores", json!({})).status, 200);
    let off = s.send(
        &root,
        "POST",
        "members/root2/disable",
        json!({"password": PASSWORD}),
    );
    assert_eq!(off.status, 200, "{}", off.body);
    for path in [
        "members",
        "accounts",
        "groups",
        "roles",
        "scores",
        "settings/catalog",
    ] {
        assert_eq!(
            s.send(&victim, "GET", path, json!({})).status,
            401,
            "{path}"
        );
        assert_eq!(
            s.with_token(&token, "GET", path, json!({})).status,
            401,
            "{path}"
        );
    }
    // The refusal reads like a wrong password, and the log says why.
    let body = json!({"name": "root2", "password": PASSWORD});
    let refused = s
        .api
        .handle(&request("POST", "session", body.to_string().into_bytes()));
    let body = json!({"name": "root2", "password": "synthetic-other-9"});
    let wrong = s
        .api
        .handle(&request("POST", "session", body.to_string().into_bytes()));
    assert_eq!((refused.status, wrong.status), (401, 401));
    assert_eq!(refused.body, wrong.body);
    assert_eq!(refused.body["error"], WRONG);
    assert!(refused.cookie.is_none());
    assert!(s.audit().contains("sign-in-refused"));
    let on = s.send(
        &root,
        "POST",
        "members/root2/enable",
        json!({"password": PASSWORD}),
    );
    assert_eq!(on.status, 200, "{}", on.body);
    assert_eq!(s.send(&victim, "GET", "members", json!({})).status, 401);
    assert_eq!(s.with_token(&token, "GET", "scores", json!({})).status, 401);
    // A new sign-in works again, with its own session.
    assert_eq!(
        s.send(&s.sign_in("root2"), "GET", "members", json!({}))
            .status,
        200
    );
}

#[test]
fn an_account_that_has_to_choose_a_password_reaches_nothing_else() {
    let s = setup();
    let root = s.sign_in("root");
    let before = s.sign_in("ada");
    let old_token = s.token(&before, "read");
    let forced = s.send(
        &root,
        "POST",
        "members/ada/force-change",
        json!({"password": PASSWORD}),
    );
    assert_eq!(forced.status, 200, "{}", forced.body);
    // The session and the token of before ended with the credential.
    assert_eq!(s.send(&before, "GET", "scores", json!({})).status, 401);
    let late = s.with_token(&old_token, "GET", "scores", json!({})).status;
    assert!(matches!(late, 401 | 403), "{late}");
    let ada = s.sign_in("ada");
    for &(method, path, _) in NIGHT {
        let reply = s.raw(&ada, method, path, b"{}");
        assert_eq!(reply.status, 403, "{method} {path}");
        assert_eq!(
            reply.body["error"], "Choose a new password first.",
            "{method} {path}"
        );
    }
    for path in [
        "policy",
        "events",
        "overview",
        "proposals",
        "audit",
        "versions",
    ] {
        let reply = s.send(&ada, "GET", path, json!({}));
        assert_eq!(
            reply.body["error"], "Choose a new password first.",
            "{path}"
        );
    }
    // A token of the account is as good as its owner. The account cannot
    // make one while it is in this state.
    let grant = json!({"scope":"read","name":"c","expires":now() + 600});
    assert_eq!(s.send(&ada, "POST", "tokens", grant).status, 403);
    // What is left: see who it is, sign out and choose a password.
    let me = s.send(&ada, "GET", "session", json!({}));
    assert_eq!(
        (me.status, me.body["must_change"].clone()),
        (200, json!(true))
    );
    let wrong = s.send(
        &ada,
        "POST",
        "password",
        json!({"current": "synthetic-x-123", "new": "synthetic-new-pw-2"}),
    );
    assert_eq!(wrong.body["error"], "The current password is wrong.");
    let chosen = s.send(
        &ada,
        "POST",
        "password",
        json!({"current": PASSWORD, "new": "synthetic-new-pw-2"}),
    );
    assert_eq!(chosen.status, 200, "{}", chosen.body);
    assert_eq!(s.send(&ada, "GET", "scores", json!({})).status, 200);
}

#[test]
fn a_member_cannot_act_on_itself_and_a_group_cannot_give_the_power_over_accounts() {
    let s = setup();
    let root = s.sign_in("root");
    for action in [
        "disable",
        "enable",
        "force-change",
        "remove",
        "end-sessions",
    ] {
        let path = format!("members/root/{action}");
        let reply = s.send(&root, "POST", &path, json!({"password": PASSWORD}));
        assert_eq!(reply.status, 403, "{action}");
    }
    for body in [
        json!({"password": PASSWORD, "roles": ["viewer"]}),
        json!({"password": PASSWORD, "roles": ["admin"]}),
    ] {
        assert_eq!(
            s.send(&root, "POST", "members/root/roles", body).status,
            403
        );
    }
    // The old routes follow the same rule.
    let body = json!({"password": PASSWORD, "roles": ["viewer"]});
    assert_eq!(
        s.send(&root, "POST", "accounts/root/roles", body).status,
        403
    );
    assert_eq!(
        s.send(
            &root,
            "POST",
            "accounts/root/remove",
            json!({"password": PASSWORD})
        )
        .status,
        403
    );
    // The admin of a viewer cannot make a viewer an admin by a group.
    let made = s.send(
        &root,
        "POST",
        "groups",
        json!({"name": "power", "permissions": ["accounts"], "password": PASSWORD}),
    );
    assert_eq!(made.status, 422, "{}", made.body);
    assert!(
        s.api
            .groups
            .list()
            .unwrap()
            .iter()
            .all(|g| g.name != "power")
    );
    // With a wrong password, the change is refused and counted.
    let bad = s.send(
        &root,
        "POST",
        "members/cleo/disable",
        json!({"password": "synthetic-x-123"}),
    );
    assert_eq!(bad.status, 403);
    assert!(s.audit().contains("member-change-failed"));
    assert!(!s.api.accounts.find("cleo").unwrap().unwrap().disabled);
    // The last admin that is enabled stays, by the member route and the old one.
    let off = s.send(
        &root,
        "POST",
        "members/root2/disable",
        json!({"password": PASSWORD}),
    );
    assert_eq!(off.status, 200);
    let second = s.sign_in("cleo");
    assert_eq!(
        s.send(
            &second,
            "POST",
            "members/root/disable",
            json!({"password": PASSWORD})
        )
        .status,
        403
    );
    for (path, body) in [
        (
            "members/root2/roles",
            json!({"password": PASSWORD, "roles": ["viewer"]}),
        ),
        (
            "accounts/root2/roles",
            json!({"password": PASSWORD, "roles": ["viewer"]}),
        ),
    ] {
        // root2 is disabled: its roles are free to change.
        assert_eq!(s.send(&root, "POST", path, body).status, 200, "{path}");
    }
    assert!(
        !s.api
            .accounts
            .find("root2")
            .unwrap()
            .unwrap()
            .roles
            .contains(&Role::Admin)
    );
    let admins = s
        .api
        .accounts
        .list()
        .unwrap()
        .iter()
        .filter(|a| !a.disabled && a.roles.contains(&Role::Admin))
        .count();
    assert_eq!(admins, 1);
}

#[test]
fn a_read_token_of_a_viewer_gets_no_tool_for_people_or_settings_and_no_tool_names_them() {
    let s = setup();
    let root = s.sign_in("root");
    let cleo = s.sign_in("cleo");
    let (admin_token, viewer_token) = (s.token(&root, "read"), s.token(&cleo, "read"));
    // People are not in the list of the tools at all, so no argument reaches them.
    for gone in [
        "accounts", "members", "member", "groups", "group", "tokens", "sessions", "webhooks",
        "approve",
    ] {
        for token in [&admin_token, &viewer_token] {
            let reply = s.mcp(token, gone, json!({"name": "ada"}));
            assert_eq!(
                reply.body["error"]["code"], -32602,
                "{gone}: {}",
                reply.body
            );
            assert!(reply.body["result"].is_null(), "{gone}");
        }
    }
    let settings: &[(&str, Value)] = &[
        ("settings_catalog", json!({})),
        ("settings_fleet", json!({})),
        ("flow_suggest", json!({"last": 10})),
        ("order_learn", json!({"last": 10})),
        ("flow_simulate", json!({})),
        ("policy_check", json!({"text": FIRST})),
        ("propose", json!({"base": 1, "summary": "x", "text": FIRST})),
    ];
    for (tool, arguments) in settings {
        let reply = s.mcp(&viewer_token, tool, arguments.clone());
        let result = &reply.body["result"];
        assert_eq!(result["isError"], true, "{tool}: {}", reply.body);
        let text = result["content"][0]["text"].as_str().unwrap();
        for leak in [
            "root2",
            "\"ada\"",
            "roles\":[\"approver",
            "webhook",
            "state",
        ] {
            assert!(!text.contains(leak), "{tool}: {text}");
        }
    }
    // The same tools answer the admin where it holds the permission, which
    // proves the answers above come from the permission and not a broken tool.
    for (tool, arguments) in &settings[..2] {
        let reply = s.mcp(&admin_token, tool, arguments.clone());
        assert_eq!(
            reply.body["result"]["isError"], false,
            "{tool}: {}",
            reply.body
        );
    }
    // A read token never proposes, also for an owner that may.
    let ada = s.sign_in("ada");
    let read = s.token(&ada, "read");
    let reply = s.mcp(
        &read,
        "propose",
        json!({"base": 1, "summary": "x", "text": FIRST}),
    );
    assert_eq!(reply.body["result"]["isError"], true);
    assert!(s.api.policies.proposals(100).is_empty());
}

#[test]
fn every_tool_of_the_list_is_a_route_that_a_token_may_reach() {
    let s = setup();
    let root = s.sign_in("root");
    let token = s.token(&root, "write");
    let listed = {
        let mut call = request(
            "POST",
            "mcp",
            json!({"jsonrpc":"2.0","id":1,"method":"tools/list"})
                .to_string()
                .into_bytes(),
        );
        call.origin = None;
        call.authorization = Some(format!("Bearer {token}"));
        s.api.mcp(call).body["result"]["tools"].clone()
    };
    let tools = listed.as_array().unwrap();
    assert_eq!(tools.len(), 23);
    for tool in tools {
        let name = tool["name"].as_str().unwrap();
        assert!(!tool["description"].as_str().unwrap().is_empty(), "{name}");
        let arguments = match tool["inputSchema"]["required"][0].as_str() {
            Some("id") => json!({"id": 1}),
            Some("name") => json!({"name": "example.com"}),
            _ => json!({}),
        };
        if matches!(
            name,
            "analytics"
                | "map"
                | "policy_check"
                | "flow_simulate"
                | "flow_suggest"
                | "order_learn"
                | "propose"
        ) {
            continue;
        }
        let reply = s.mcp(&token, name, arguments);
        assert_eq!(reply.status, 200, "{name}");
        let denied = reply.body["result"]["structuredContent"]["data"]["error"]
            .as_str()
            .unwrap_or("");
        assert_ne!(denied, "Outside the access token scope.", "{name}");
    }
}

#[test]
fn a_token_that_is_turned_away_is_counted_in_the_limit_of_the_token() {
    let s = setup();
    let root = s.sign_in("root");
    let token = s.token(&root, "read");
    let mut last = 0;
    for _ in 0..70 {
        last = s.with_token(&token, "POST", "members", json!({})).status;
        if last == 429 {
            break;
        }
        assert_eq!(last, 403);
    }
    assert_eq!(last, 429);
    assert_eq!(s.with_token(&token, "GET", "scores", json!({})).status, 429);
}
