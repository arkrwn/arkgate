//! OpenAPI contract for the JSON admin API. Examples are synthetic.
use serde_json::{Value, json};

const POLICY: &str = "schema-version 1\nroute \"app\" { match path-prefix=\"/\"; upstream \"app\"; on-engine-error \"fail-closed\" }\n";

/// A policy with a flow of two steps, for the example of a simulation.
const FLOW_POLICY: &str = "schema-version 1\nroute \"start\" { match method=\"POST\" path=\"/checkout\"; upstream \"app\"; on-engine-error \"fail-closed\" }\nroute \"submit\" { match method=\"POST\" path=\"/checkout/submit\"; upstream \"app\"; on-engine-error \"fail-closed\" }\nflow \"checkout\" {\n    mode \"shadow\"\n    expires \"15m\"\n    step \"start\" route=\"start\"\n    step \"submit\" route=\"submit\" { after \"start\"; once; end }\n}\n";

fn object(properties: Value, required: &[&str]) -> Value {
    json!({"type":"object","properties":properties,"required":required})
}

fn request(properties: Value, required: &[&str], example: Value) -> Value {
    let mut schema = object(properties, required);
    schema["additionalProperties"] = json!(false);
    json!({"required":true,"content":{"application/json":{"schema":schema,"example":example}}})
}

// The envelope is stable. Policy models, event fields and metrics may grow.
fn response(example: &Value) -> Value {
    let mut fields = json!({});
    let mut required = Vec::new();
    if let Some(map) = example.as_object() {
        for (name, value) in map {
            required.push(name.as_str());
            fields[name] = match value {
                Value::Array(_) => json!({"type":"array"}),
                Value::Object(_) => json!({"type":"object"}),
                Value::Bool(_) => json!({"type":"boolean"}),
                Value::String(_) => json!({"type":"string"}),
                Value::Number(_) => json!({"type":"integer"}),
                _ => json!({}),
            };
            match name.as_str() {
                "rows" | "events" => {
                    fields[name] =
                        json!({"type":"array","items":{"$ref":"#/components/schemas/Event"}})
                }
                // The groups of Analytics are series. Those of accounts are
                // not, and their examples show it.
                "groups" | "decisions" if value[0].is_null() || !value[0]["total"].is_null() => {
                    fields[name] =
                        json!({"type":"array","items":{"$ref":"#/components/schemas/Series"}})
                }
                "warnings" => {
                    fields[name] = json!({"type":"array","maxItems":32,"items":{"type":"string"},
                        "description":"Names that no answering proxy declares, such as an address list or a honeypot upstream. Empty when nothing is known to be missing."})
                }
                "proposal" => fields[name] = json!({"$ref":"#/components/schemas/Proposal"}),
                "proposals" => {
                    fields[name] =
                        json!({"type":"array","items":{"$ref":"#/components/schemas/Proposal"}})
                }
                "total" => {
                    fields[name]["description"] =
                        json!("Estimated request count including sample weights.")
                }
                "stored" => {
                    fields[name]["description"] =
                        json!("Matching stored records before the rows limit.")
                }
                "sampled" => fields[name]["description"] = json!("True when total exceeds stored."),
                "storage" => {
                    fields[name]["description"] =
                        json!("Where the answer comes from: files or clickhouse.")
                }
                "degraded" => {
                    fields[name]["description"] = json!(
                        "True when ClickHouse is set up and did not answer, so the files did."
                    )
                }
                _ => (),
            }
            if matches!(
                name.as_str(),
                "active" | "model" | "oldest" | "inspection_ms"
            ) {
                fields[name] = json!({"type":[match name.as_str(){"oldest"=>"integer","inspection_ms"=>"number",_=>"object"},"null"]});
            }
        }
    }
    json!({"description":"Success","content":{"application/json":{"schema":object(fields,&required),"example":example}}})
}

fn schemas() -> Value {
    let s = json!({"type":"string"});
    let n = json!({"type":"integer","minimum":0});
    let optional = json!({"type":["string","null"]});
    let nullable = json!({"type":["integer","null"]});
    let strings = json!({"type":"array","items":s});
    let behavior_stage = json!({
        "type":["object","null"],
        "properties":{"score":s,"level":n,"action":s,"reason":s}
    });
    let behavior_evidence = json!({"type":"object","properties":{"samples":n}});
    let behavior_signal = json!({
        "type":"object",
        "properties":{
            "id":s,"contribution":n,"confidence":n,"window_s":n,"evidence":behavior_evidence
        }
    });
    let behavior = json!({
        "type":["object","null"],
        "description":"Behavior analysis record of a request on a route with a behavior node, absent when no signal fired and no stage holds or when the store has no column for it",
        "properties":{
            "mode":s,"entity":{"type":"string","enum":["ip","network","subject"]},
            "scores":{"type":"object","additionalProperties":n},
            "stage":behavior_stage,
            "signals":{"type":"array","items":behavior_signal},
            "also":{
                "type":"array","maxItems":2,
                "description":"The same for the other kinds of client of the request: its network and the subject of its token",
                "items":{"type":"object","properties":{
                    "entity":{"type":"string","enum":["network","subject"]},
                    "scores":{"type":"object","additionalProperties":n},
                    "stage":behavior_stage,
                    "signals":{"type":"array","items":behavior_signal}
                }}
            }
        }
    });
    let flow = json!({
        "type":["object","null"],
        "description":"Sequence flow record of a request on a route that is a step of a flow, absent when the route is no step or when the store has no column for it",
        "properties":{
            "id":s,"step":s,"mode":s,
            "verdict":{"type":"string","enum":["start","pass","reject"]},
            "cause":optional,"completed":{"type":"boolean"},"journey":optional
        }
    });
    let agent = json!({
        "type":["object","null"],
        "description":"What the proxy made of a request that said it was an agent, by a signature or by its User-Agent, absent for a request that said nothing of the kind or when the store has no column for it",
        "properties":{
            "verdict":{"type":"string","enum":["verified","refused","impostor","invalid","unknown"]},
            "name":optional,"why":optional,"keyid":optional,"from":optional
        }
    });
    let given = json!({
        "type":["object","null"],
        "description":"A request for an object that the application gave to another client (foreign) or to nobody while the client was listed its own (ungiven), absent for every other request or when the store has no column for it",
        "properties":{
            "verdict":{"type":"string","enum":["foreign","ungiven"]},
            "kind":s,"answered":{"type":"boolean"},"again":{"type":"boolean"}
        }
    });
    let prompt = json!({
        "type":["object","null"],
        "description":"What the proxy made of the prompt of the request and of its answer, on a route with a prompt node, absent on every other route, for a request without a text there whose answer carried no mark and had no body, and when the store is ClickHouse. It has no text of either.",
        "properties":{
            "bytes":{"type":"integer","minimum":0,"description":"The bytes of the texts that the request has the model read."},
            "texts":{"type":"integer","minimum":0},
            "tries":{"type":"integer","minimum":1,"description":"How many prompts in a row of the client were near the one before and not the same."},
            "answered":{"type":"integer","minimum":1,"description":"The bytes of the answer, as the client got them."},
            "signs":{"type":"array","items":{"type":"string","enum":["hidden","turn","varied","over","leaked"]}}
        }
    });
    let shape = json!({
        "type":["object","null"],
        "description":"The shape of the connection of the request and what it says of the request, absent without the shapes node of the behavior block, for a request without a shape that nothing is said of, and when the store is ClickHouse. A shape is 16 hex digits that name a program and no client.",
        "properties":{
            "tls":{"type":"string","pattern":"^[0-9a-f]{16}$"},
            "h2":{"type":"string","pattern":"^[0-9a-f]{16}$"},
            "says":{"type":"string","enum":["chromium","gecko","webkit"]},
            "signs":{"type":"array","items":{"type":"string","enum":["listed","http1","rare","rare-h2","moved","carried"]}}
        }
    });
    let event = object(
        json!({
            "timestamp":n,"request_id":n,"trace":optional,"trace_context":optional,"replica":s,"weight":{"type":"number","exclusiveMinimum":0},
            "policy":s,"mode":s,"method":s,"protocol":s,"host":optional,"path":optional,
            "user_agent":optional,"origin":optional,"referer":optional,
            "headers":{"type":"object","additionalProperties":s},"country":optional,"asn":nullable,"lists":strings,
            "route":optional,"peer":s,"ingress":optional,"client":s,"identity_discarded":{"type":"boolean"},
            "decision":s,"reasons":strings,"shadow_reasons":strings,"matched":strings,"score":nullable,
            "behavior":behavior,"flow":flow,"agent":agent,"given":given,"shape":shape,"prompt":prompt,
            "engine_us":n,"total_us":n,"held_ms":nullable,"status":n
        }),
        &["timestamp", "request_id", "replica", "decision"],
    );
    let proposal = object(
        json!({
            "id":n,"author":s,"created":n,"summary":s,"base":n,"hash":s,
            "state":{"type":"string","enum":["pending","approved","rejected","withdrawn"]},
            "decided_by":optional,"decided":nullable,"note":s,"text":s
        }),
        &[
            "id", "author", "created", "summary", "base", "hash", "state",
        ],
    );
    let series = object(
        json!({"name":optional,"total":n,"values":{"type":"array","items":n}}),
        &["name", "total", "values"],
    );
    json!({"Event":event,"Proposal":proposal,"Series":series})
}

pub fn document() -> Value {
    let mut doc = json!({
        "openapi":"3.1.0",
        "info":{"title":"Arkgate admin API","version":"1","description":"HTTPS only. Browser writes require a matching Origin and X-Arkgate-Token from the session, except sign-in which needs only Origin. Bearer tokens are limited to 60 requests per minute."},
        "servers":[{"url":"/api/v1"}],
        "components":{"securitySchemes":{
            "session":{"type":"apiKey","in":"cookie","name":super::api::COOKIE},
            "csrf":{"type":"apiKey","in":"header","name":"X-Arkgate-Token"},
            "token":{"type":"http","scheme":"bearer"}
        },"responses":{},"schemas":schemas()},
        "paths":{}
    });
    for (code, message) in [
        ("400", "Invalid request"),
        ("401", "Sign in first."),
        ("403", "Permission or request token refused"),
        ("404", "Not found."),
        ("408", "The request took too long to arrive."),
        ("409", "Policy or proposal changed"),
        ("413", "Request too large"),
        ("415", "Send application/json."),
        ("422", "Invalid input"),
        ("429", "Too many requests"),
        ("500", "Internal error"),
        ("503", "Busy. Try again in a moment."),
    ] {
        doc["components"]["responses"][code] = json!({"description":message,"content":{"application/json":{
            "schema":object(json!({"error":{"type":"string"},"problems":{"type":"array"}}),&["error"]),
            "example":{"error":message}
        }}});
    }
    let mut add = |method: &str,
                   path: &str,
                   summary: &str,
                   bearer: bool,
                   body: Value,
                   example: Value| {
        let mut security = if method == "get" {
            json!([{"session":[]}])
        } else {
            json!([{"session":[],"csrf":[]}])
        };
        if bearer && let Value::Array(choices) = &mut security {
            choices.push(json!({"token":[]}));
        }
        if path == "/session" && method == "post" {
            security = json!([]);
        }
        let code = match (method, path) {
            ("post", "/proposals" | "/tokens" | "/webhooks" | "/alerts" | "/destinations") => "201",
            ("post", "/webhooks/{id}/test" | "/destinations/{id}/test") => "202",
            _ => "200",
        };
        let mut op =
            json!({"summary":summary,"security":security,"responses":{(code):response(&example)}});
        for err in [
            "400", "401", "403", "404", "408", "409", "413", "415", "422", "429", "500", "503",
        ] {
            op["responses"][err] = json!({"$ref":format!("#/components/responses/{err}")});
        }
        let text = [
            "/tokens/",
            "/sessions/",
            "/webhooks/",
            "/alerts/",
            "/destinations/",
        ]
        .iter()
        .any(|start| path.starts_with(start));
        if path.contains("{id}") {
            let (schema, example) = if text {
                (json!({"type":"string"}), json!("abcd"))
            } else {
                (json!({"type":"integer","minimum":1}), json!(1))
            };
            op["parameters"] = json!([{"name":"id","in":"path","required":true,"schema":schema,"example":example}]);
        }
        if path.contains("{name}") {
            op["parameters"] = json!([{"name":"name","in":"path","required":true,"schema":{"type":"string"},"example":"ben"}]);
        }
        if !body.is_null() {
            op["requestBody"] = body;
        }
        if path == "/analytics" {
            op["requestBody"]["content"]["application/json"]["schema"]["oneOf"] = json!([
                {"required":["last"],"not":{"anyOf":[{"required":["from"]},{"required":["to"]}]}},
                {"required":["from"],"not":{"required":["last"]}}
            ]);
        }
        doc["paths"][path][method] = op;
    };
    let s = json!({"type":"string"});
    let n = json!({"type":"integer","minimum":0});
    let session = json!({"name":"alex","roles":["editor"],"groups":["oncall"],"permissions":["read","propose","notify"],"csrf":"example"});
    let version = json!({"sequence":1,"text":POLICY,"summary":"Initial","author":"operator","published":1800000000,"hash":"example","approver":null,"proposal":null});
    let proposal = json!({"id":1,"base":1,"summary":"Update","author":"alex","state":"pending","created":1800000010,"hash":"example","text":POLICY});
    let note = || {
        request(
            json!({"note":{"type":"string","maxLength":1000}}),
            &[],
            json!({"note":"Reviewed"}),
        )
    };
    add(
        "post",
        "/session",
        "Sign in with a local account",
        false,
        request(
            json!({"name":s,"password":{"type":"string","format":"password"}}),
            &["name", "password"],
            json!({"name":"alex","password":"example"}),
        ),
        session,
    );
    add(
        "get",
        "/session",
        "Read your session and CSRF token",
        false,
        Value::Null,
        json!({"name":"alex","roles":["editor"],"groups":["oncall"],"permissions":["read","propose","notify"],"csrf":"example","local":true,"must_change":false}),
    );
    add(
        "delete",
        "/session",
        "Sign out",
        false,
        Value::Null,
        json!({}),
    );
    add(
        "get",
        "/tokens",
        "List your local access tokens",
        false,
        Value::Null,
        json!({"tokens":[{"id":"abcd","name":"report","scope":"read","used":null,"expires":1800000000}]}),
    );
    add(
        "post",
        "/tokens",
        "Issue a token for up to 365 days. Copy the secret once.",
        false,
        request(
            json!({"name":{"type":"string","maxLength":64},"expires":{"type":"integer","description":"Future Unix time in seconds"},"scope":{"type":"string","enum":["read","write"],"default":"read"}}),
            &["name", "expires"],
            json!({"name":"report","expires":1800000000}),
        ),
        json!({"id":"abcd","token":"example"}),
    );
    add(
        "delete",
        "/tokens/{id}",
        "Revoke your token",
        false,
        Value::Null,
        json!({}),
    );
    let filter = object(
        json!({"field":s,"op":{"enum":["is","is_not","contains","not_contains","starts_with","not_starts_with","at_least","at_most"]},"values":{"type":"array","minItems":1,"maxItems":50,"items":{"type":"string","maxLength":512}}}),
        &["field", "op", "values"],
    );
    let secret = json!({"type":"string","format":"password","description":"Your own password. A session alone is not enough for this change."});
    let roles = json!({"type":"array","items":{"type":"string","enum":["viewer","editor","approver","admin"]}});
    let events =
        json!({"type":"array","items":{"type":"string","enum":["change","proxy","account"]}});
    add(
        "get",
        "/sessions",
        "List your open sessions",
        false,
        Value::Null,
        json!({"sessions":[{"id":"0123456789abcdef","peer":"192.0.2.1","created":1800000000,"seen":1800000100,"current":true}]}),
    );
    add(
        "delete",
        "/sessions/{id}",
        "End one of your sessions",
        false,
        Value::Null,
        json!({}),
    );
    add(
        "post",
        "/password",
        "Change your own password. Your other sessions and your access tokens end.",
        false,
        request(
            json!({"current":{"type":"string","format":"password"},"new":{"type":"string","format":"password"}}),
            &["current", "new"],
            json!({"current":"example","new":"another example"}),
        ),
        json!({}),
    );
    add(
        "get",
        "/settings",
        "Read the settings of the process file as an admin. A file with a secret shows only that it is set.",
        false,
        Value::Null,
        json!({"settings":[{"name":"history-days","value":"31","days":31,"changed":false}]}),
    );
    add(
        "post",
        "/settings/history-days",
        "Set for how many days requests stay in the history, with a session and a password. Fewer days remove the older requests for good. Without `days` the process file decides again.",
        false,
        request(
            json!({"password":secret,"days":{"type":"integer","minimum":1,"maximum":366}}),
            &["password"],
            json!({"password":"example","days":7}),
        ),
        json!({"days":7,"changed":true}),
    );
    add(
        "get",
        "/settings/catalog",
        "List every setting of the process files and of the policy outside its routes, with its value where the admin server knows one, its default, where it comes from, how it changes and what it does. Experimental.",
        true,
        Value::Null,
        json!({"items":[{"id":"admin.history-days","area":"admin","section":"Analytics","name":"history-days","what":"Days that requests stay in the history.","default":"31","value":["31"],"source":"default","change":"page","restart":false,"safe":true,"line":"history-days 31","why":""}]}),
    );
    add(
        "get",
        "/settings/fleet",
        "Read what the admin server knows about each proxy: where it looks, the replicas with their policy version, and the upstreams of the active version. Experimental.",
        true,
        Value::Null,
        json!({"proxies":[{"name":"proxy-a","place":"127.0.0.1:9090","up":1,"replicas":[]}],"version":{"sequence":1,"hash":"example"},"upstreams":[],"upstream_networks":["10.0.0.0/8"],"note":"Listeners, limits and certificates of a proxy are in its own process file."}),
    );
    add(
        "get",
        "/settings/export",
        "Download the configuration that is safe to show as one document for support. No secret and no path of a key or a secret is in it. The audit log gets an entry. Experimental.",
        false,
        Value::Null,
        json!({"format":"arkgate-settings","arkgate":"0.0.0","exported":1800000000,"note":"No secret is in this file.","settings":[],"fleet":{}}),
    );
    add(
        "get",
        "/accounts",
        "List the local accounts as an admin",
        true,
        Value::Null,
        json!({"accounts":[{"name":"ben","roles":["editor"],"groups":["oncall"],"changed":1800000000}]}),
    );
    let held = json!({"type":"array","items":{"type":"string","enum":["propose","approve","notify","settings"]}});
    add(
        "get",
        "/groups",
        "List the groups of your own making and the built-in ones as an admin",
        true,
        Value::Null,
        json!({"groups":[{"name":"oncall","permissions":["notify"],"changed":1800000000}],
            "built_in":[{"name":"viewer","permissions":["read"]}]}),
    );
    add(
        "post",
        "/groups",
        "Make a group as an admin",
        false,
        request(
            json!({"password":secret,"name":s,"permissions":held}),
            &["password", "name", "permissions"],
            json!({"password":"example","name":"oncall","permissions":["notify"]}),
        ),
        json!({}),
    );
    add(
        "post",
        "/groups/{name}/change",
        "Set the permissions of a group that you are not in, as an admin. The sessions of its members end.",
        false,
        request(
            json!({"password":secret,"permissions":held}),
            &["password", "permissions"],
            json!({"password":"example","permissions":["notify","settings"]}),
        ),
        json!({}),
    );
    add(
        "post",
        "/groups/{name}/remove",
        "Remove a group that no account is in, as an admin",
        false,
        request(
            json!({"password":secret}),
            &["password"],
            json!({"password":"example"}),
        ),
        json!({}),
    );
    add(
        "post",
        "/accounts",
        "Create a local account as an admin",
        false,
        request(
            json!({"password":secret,"name":s,"roles":roles,"groups":{"type":"array","items":{"type":"string"}},"new_password":{"type":"string","format":"password"}}),
            &["password", "name", "roles", "new_password"],
            json!({"password":"example","name":"ben","roles":["editor"],"new_password":"another example"}),
        ),
        json!({}),
    );
    add(
        "post",
        "/accounts/{name}/roles",
        "Set the roles of another account as an admin",
        false,
        request(
            json!({"password":secret,"roles":roles,"groups":{"type":"array","items":{"type":"string"},"description":"Left out, the groups stay as they are."}}),
            &["password", "roles"],
            json!({"password":"example","roles":["approver"]}),
        ),
        json!({}),
    );
    add(
        "post",
        "/accounts/{name}/password",
        "Set the password of another account as an admin. Its sessions end.",
        false,
        request(
            json!({"password":secret,"new_password":{"type":"string","format":"password"}}),
            &["password", "new_password"],
            json!({"password":"example","new_password":"another example"}),
        ),
        json!({}),
    );
    add(
        "post",
        "/accounts/{name}/remove",
        "Remove another account as an admin",
        false,
        request(
            json!({"password":secret}),
            &["password"],
            json!({"password":"example"}),
        ),
        json!({}),
    );
    // Members, groups with members, and the reference of the roles. Each change takes the password of
    // the admin and never acts on the account of the admin.
    let who = json!({"name":"ben","display":"Ben","method":"password","roles":["editor"],"groups":["oncall"],
        "permissions":["read","propose","notify"],"disabled":false,"last_sign_in":1800000000,"sessions":1,
        "must_change":false,"you":false});
    add(
        "get",
        "/roles",
        "The built-in roles, the permissions and the matrix of areas, as the server uses them",
        true,
        Value::Null,
        json!({"roles":[{"name":"viewer","summary":"Reads.","permissions":["read"]}],
            "permissions":[{"id":"read","label":"Read","summary":"See everything that is not secret.","group":false}],
            "matrix":[{"id":"policy","label":"Policy and flows","cells":{"view":"read","propose":null,"approve":null,"manage":null}}],
            "actions":["view","propose","approve","manage"]}),
    );
    add(
        "get",
        "/members",
        "List the local accounts and the identities of the sign-in provider as an admin",
        true,
        Value::Null,
        json!({"members":[who],"enabled_admins":1,
            "limits":{"accounts":1000,"display":64,"note":280,"groups":64,"names":50,"password":[12,256]}}),
    );
    add(
        "post",
        "/members",
        "Create a local account with a profile as an admin",
        false,
        request(
            json!({"password":secret,"name":s,"display":s,"note":s,"roles":roles,"groups":{"type":"array","items":{"type":"string"}},
                "new_password":{"type":"string","format":"password"},"must_change":{"type":"boolean"}}),
            &["password", "name", "roles", "new_password"],
            json!({"password":"example","name":"ben","roles":["editor"],"new_password":"another example"}),
        ),
        json!({}),
    );
    add(
        "get",
        "/members/{name}",
        "One member with the reason for each permission, the sessions, the access tokens and the latest audit entries as an admin",
        true,
        Value::Null,
        json!({"member":{"name":"ben","method":"password","roles":["editor"],"groups":[],
            "permissions":[{"permission":"read","sources":[{"kind":"all","name":"every account"}]}],
            "disabled":false,"last_admin":false},
            "sessions":[{"id":"0123456789abcdef","peer":"192.0.2.1","created":1800000000,"seen":1800000100,"current":false}],
            "tokens":[{"id":"abcd","name":"report","scope":"read","used":null,"expires":1800000000}],
            "audit":[{"time":1800000000,"who":"root","action":"member-create","target":"ben"}]}),
    );
    let confirmed = |fields: Value, need: &[&str], example: Value| {
        let mut properties = json!({"password":secret});
        if let (Some(base), Some(more)) = (properties.as_object_mut(), fields.as_object()) {
            base.extend(more.clone());
        }
        let mut required = vec!["password"];
        required.extend_from_slice(need);
        request(properties, &required, example)
    };
    for (action, summary, body, answer) in [
        (
            "profile",
            "Set the display name and the note of a member. Nobody uses them to sign in.",
            confirmed(
                json!({"display":{"type":"string","maxLength":64},"note":{"type":"string","maxLength":280}}),
                &[],
                json!({"password":"example","display":"Ben","note":"Night shift"}),
            ),
            json!({}),
        ),
        (
            "disable",
            "Disable a member. It cannot sign in, and its sessions and access tokens stop at once. The last enabled admin cannot be disabled.",
            confirmed(json!({}), &[], json!({"password":"example"})),
            json!({}),
        ),
        (
            "enable",
            "Enable a disabled member. Its old sessions and tokens stay ended.",
            confirmed(json!({}), &[], json!({"password":"example"})),
            json!({}),
        ),
        (
            "force-change",
            "Make a local account choose a new password at its next sign-in. Its sessions and tokens end.",
            confirmed(json!({}), &[], json!({"password":"example"})),
            json!({}),
        ),
        (
            "reset-password",
            "Set a new password for a local account. It has to choose another at its next sign-in unless must_change is false. Its sessions and tokens end.",
            confirmed(
                json!({"new_password":{"type":"string","format":"password"},"must_change":{"type":"boolean"}}),
                &["new_password"],
                json!({"password":"example","new_password":"another example"}),
            ),
            json!({}),
        ),
        (
            "roles",
            "Set the roles, and the groups when given, of a local account. The last enabled admin cannot lose the role admin.",
            confirmed(
                json!({"roles":roles,"groups":{"type":"array","items":{"type":"string"}}}),
                &["roles"],
                json!({"password":"example","roles":["approver"]}),
            ),
            json!({}),
        ),
        (
            "remove",
            "Remove a local account. The last enabled admin cannot be removed.",
            confirmed(json!({}), &[], json!({"password":"example"})),
            json!({}),
        ),
        (
            "end-sessions",
            "End one session of a member by its id, or all of them when no id is given.",
            confirmed(
                json!({"id":s}),
                &[],
                json!({"password":"example","id":"0123456789abcdef"}),
            ),
            json!({"ended":1}),
        ),
        (
            "revoke-token",
            "Revoke one access token of a local account.",
            confirmed(
                json!({"id":s}),
                &["id"],
                json!({"password":"example","id":"abcd"}),
            ),
            json!({}),
        ),
    ] {
        add(
            "post",
            &format!("/members/{{name}}/{action}"),
            summary,
            false,
            body,
            answer,
        );
    }
    add(
        "get",
        "/groups/{name}",
        "A group with its members. A built-in group lists the members that have the role of that name.",
        true,
        Value::Null,
        json!({"name":"oncall","built_in":false,"permissions":["notify"],"changed":1800000000,
            "members":[{"name":"ben","display":"Ben","method":"password","disabled":false}]}),
    );
    for (action, summary) in [
        (
            "add",
            "Add local accounts to a group of your own making as an admin. Their sessions end.",
        ),
        (
            "remove",
            "Take local accounts out of a group of your own making as an admin. Their sessions end.",
        ),
    ] {
        add(
            "post",
            &format!("/groups/{{name}}/members/{action}"),
            summary,
            false,
            request(
                json!({"password":secret,"names":{"type":"array","minItems":1,"maxItems":50,"items":{"type":"string"}}}),
                &["password", "names"],
                json!({"password":"example","names":["ben"]}),
            ),
            json!({"changed":1}),
        );
    }
    add(
        "get",
        "/webhooks",
        "List the webhooks with their last deliveries and the alerts as an admin",
        false,
        Value::Null,
        json!({"webhooks":[],"alerts":[],"private":false}),
    );
    add(
        "post",
        "/webhooks",
        "Create a webhook as an admin. Copy the secret once.",
        false,
        request(
            json!({"password":secret,"name":s,"url":{"type":"string","format":"uri"},"events":events,"enabled":{"type":"boolean"}}),
            &["password", "name", "url", "events"],
            json!({"password":"example","name":"chat","url":"https://hooks.example/in","events":["change"]}),
        ),
        json!({"id":"abcd","secret":"example"}),
    );
    add(
        "post",
        "/webhooks/{id}/change",
        "Change the name, address, events or state of a webhook as an admin",
        false,
        request(
            json!({"password":secret,"name":s,"url":{"type":"string","format":"uri"},"events":events,"enabled":{"type":"boolean"}}),
            &["password"],
            json!({"password":"example","enabled":false}),
        ),
        json!({}),
    );
    add(
        "post",
        "/webhooks/{id}/secret",
        "Replace the secret of a webhook as an admin. Copy the new one once.",
        false,
        request(
            json!({"password":secret}),
            &["password"],
            json!({"password":"example"}),
        ),
        json!({"secret":"example"}),
    );
    add(
        "post",
        "/webhooks/{id}/remove",
        "Remove a webhook as an admin",
        false,
        request(
            json!({"password":secret}),
            &["password"],
            json!({"password":"example"}),
        ),
        json!({}),
    );
    add(
        "post",
        "/webhooks/{id}/test",
        "Queue a message of the event webhook.test as an admin",
        false,
        request(json!({}), &[], json!({})),
        json!({}),
    );
    let kinds = json!({"type":"array","maxItems":4,"items":{"type":"string","enum":["change","proxy","account","alert"]}});
    let destination = json!({"password":secret,"name":s,"url":{"type":"string","format":"uri","description":"HTTPS only, with the rules of a webhook. For a chat service this address is the secret: it is given once and never shown again."},"header":{"type":"string","description":"Collector only: the name of the one header. Host, content-length, cookie and the other headers of the connection are refused."},"value":{"type":"string","description":"Collector only: the value of the header, or the routing key for the format pagerduty. A secret: given once and never shown again."},"format":{"type":"string","enum":["slack","discord","teams","telegram","json-lines","json-array","splunk-hec","elastic-bulk","datadog","loki","new-relic","pagerduty","opsgenie"],"description":"The body that the service at the address reads. The first four are for the kind slack, the rest for the kind collector. Without it a chat destination sends `slack` and a collector `json-lines`."},"channel":{"type":"string","description":"Format telegram only: the chat that gets the message, a number or `@name`."},"events":kinds,"enabled":{"type":"boolean"}});
    add(
        "get",
        "/destinations",
        "List the chat, collector and syslog destinations with their state, and the audit stream, as an admin. No address of a chat service and no header value is in it.",
        false,
        Value::Null,
        json!({"destinations":[],"stream":[],"limit":16,"peer_to":[]}),
    );
    let mut made = destination.clone();
    made["kind"] = json!({"type":"string","enum":["slack","collector"]});
    add(
        "post",
        "/destinations",
        "Create a chat or collector destination as an admin. A syslog destination is declared in the process file and cannot be made here.",
        false,
        request(
            made,
            &["password", "kind", "name", "url", "events"],
            json!({"password":"example","kind":"collector","name":"siem","url":"https://siem.example/collector","header":"Authorization","value":"example","events":["alert"]}),
        ),
        json!({"id":"abcd"}),
    );
    add(
        "post",
        "/destinations/{id}/change",
        "Change the name, address, header, format, events or state of a destination that the web UI made, as an admin",
        false,
        request(
            destination,
            &["password"],
            json!({"password":"example","enabled":false}),
        ),
        json!({}),
    );
    add(
        "post",
        "/destinations/{id}/remove",
        "Remove a destination that the web UI made, as an admin",
        false,
        request(
            json!({"password":secret}),
            &["password"],
            json!({"password":"example"}),
        ),
        json!({}),
    );
    add(
        "post",
        "/destinations/{id}/test",
        "Queue a test message for a destination, a declared syslog one too, as an admin",
        false,
        request(json!({}), &[], json!({})),
        json!({}),
    );
    add(
        "post",
        "/destinations/stream",
        "Say which destinations get every entry of the audit log, as an admin",
        false,
        request(
            json!({"password":secret,"destinations":{"type":"array","maxItems":20,"items":{"type":"string"}}}),
            &["password", "destinations"],
            json!({"password":"example","destinations":["abcd"]}),
        ),
        json!({}),
    );
    let alert = json!({"password":secret,"name":s,"filters":{"type":"array","maxItems":20,"items":filter},"limit":{"type":"integer","minimum":1},"minutes":{"type":"integer","minimum":1,"maximum":60},"enabled":{"type":"boolean"}});
    add(
        "post",
        "/alerts",
        "Create an alert on the number of requests that match filters, as an admin",
        false,
        request(
            alert.clone(),
            &["password", "name", "filters", "limit", "minutes"],
            json!({"password":"example","name":"admin area","filters":[{"field":"path","op":"starts_with","values":["/admin"]}],"limit":100,"minutes":5}),
        ),
        json!({"id":"abcd"}),
    );
    add(
        "post",
        "/alerts/{id}/change",
        "Change the name, filters, limit, period or state of an alert as an admin",
        false,
        request(
            alert,
            &["password"],
            json!({"password":"example","limit":200}),
        ),
        json!({}),
    );
    add(
        "post",
        "/alerts/{id}/remove",
        "Remove an alert as an admin",
        false,
        request(
            json!({"password":secret}),
            &["password"],
            json!({"password":"example"}),
        ),
        json!({}),
    );
    add(
        "get",
        "/overview",
        "Read proxies, counters and active policy",
        true,
        Value::Null,
        json!({"replicas":[],"points":[],"reasons":[],"inspection_ms":null,"active":version,"waiting":[]}),
    );
    add(
        "get",
        "/events",
        "List recent requests from the proxies",
        true,
        Value::Null,
        json!({"events":[]}),
    );
    add(
        "get",
        "/judgments",
        "List the model judgments of recent events, and what was not judged",
        true,
        Value::Null,
        json!({"enabled":false,"judgments":[],"counts":{}}),
    );
    add(
        "get",
        "/scores",
        "List the clients with the highest combined scores in recent events",
        true,
        Value::Null,
        json!({"clients":[]}),
    );
    add(
        "post",
        "/analytics",
        "Search history by last seconds or from and optional to (Unix seconds)",
        true,
        request(
            json!({"last":n,"from":n,"to":n,"group":s,"rows":n,"filters":{"type":"array","maxItems":20,"items":filter}}),
            &[],
            json!({"last":3600,"rows":20}),
        ),
        json!({"step":30,"first":0,"last":3570,"from":0,"to":3600,"total":0,"stored":0,"sampled":false,"oldest":null,"decisions":[],"groups":[],"top":{},"inspection_ms":null,"rows":[],"storage":"files","degraded":false}),
    );
    add(
        "post",
        "/map",
        "Count requests per path through source, listener, domain, route and upstream (experimental)",
        true,
        request(
            json!({"last":n,"from":n,"to":n,"sources":{"type":"string","enum":["country","network"]},"only_blocked":{"type":"boolean"},"through":{"type":"object","additionalProperties":false,"required":["layer","label"],"properties":{"layer":{"type":"string","enum":["source","listener","domain","route","upstream"]},"label":s}},"filters":{"type":"array","maxItems":20,"items":filter}}),
            &[],
            json!({"last":3600,"sources":"country"}),
        ),
        json!({"from":0,"to":3600,"total":0,"stored":0,"sampled":false,"degraded":false,"capped":false,"storage":"files","sources":"country","only_blocked":false,"layers":["source","listener","domain","route","upstream"],"max_per_layer":40,"nodes":[],"links":[],"countries":[],"unknown_country":{"requests":0,"blocked":0,"shadow":0,"errors":0}}),
    );
    add(
        "post",
        "/map/live",
        "Count the newest requests per country for the live map: totals and the top reason per country, the requests from addresses on the address lists that report, the newest requests that a rule acted on, a course of the last five minutes and the places of the proxies. No client address, path or header is in the answer (experimental)",
        true,
        request(
            json!({"window":{"type":"integer","minimum":5,"maximum":86400,"default":60},"decision":{"type":"string","enum":["allow","block","respond","divert","shadow","stopped"]},"domain":{"type":"string","minLength":1,"maxLength":253},"route":{"type":"string","minLength":1,"maxLength":64},"reason":{"type":"string","minLength":1,"maxLength":64},"list":{"type":"string","minLength":1,"maxLength":64,"pattern":"^[a-z0-9._-]+$","description":"Only requests from an address on this address list. A list counts when its line in the process file of the proxy has `report`."},"after":{"type":"integer","minimum":0,"description":"The cursor of the answer before. `fresh` then counts only what came since."}}),
            &[],
            json!({"window":60}),
        ),
        json!({"time":0,"window":60,"source":"memory","sampled":false,"cursor":0,"lookup":false,"totals":{"requests":0,"stopped":0,"allow":0,"block":0,"respond":0,"divert":0,"shadow":0},"unknown":{"requests":0,"stopped":0,"allow":0,"block":0,"respond":0,"divert":0,"shadow":0},"others":{"requests":0,"stopped":0,"allow":0,"block":0,"respond":0,"divert":0,"shadow":0},"listed":{"requests":0,"stopped":0,"allow":0,"block":0,"respond":0,"divert":0,"shadow":0},"lists":[],"countries":[],"reasons":[],"latest":[],"fresh":[],"rate":{"requests":0,"stopped":0},"course":{"first":0,"step":5,"requests":[],"stopped":[]},"places":[]}),
    );
    add(
        "get",
        "/policy",
        "Read the active policy",
        true,
        Value::Null,
        json!({"version":version,"model":{},"upstream_networks":["10.0.0.0/8"]}),
    );
    add(
        "post",
        "/policy/check",
        "Compile and test KDL as an editor. `warnings` names an address list or a honeypot upstream that the policy uses and a proxy does not declare. A warning refuses nothing.",
        true,
        request(json!({"text":s}), &["text"], json!({"text":POLICY})),
        json!({"hash":"example","model":{},"warnings":[]}),
    );
    let staged = json!({"type":"object","additionalProperties":false,"required":["step"],"properties":{
        "step":{"type":"string","maxLength":48,"description":"The id of a step of the flow."},
        "status":{"type":"integer","minimum":100,"maximum":599,"default":200,"description":"What the upstream answers with."},
        "wait_s":{"type":"integer","minimum":0,"maximum":86400,"default":0,"description":"Seconds that pass before this request."},
        "fresh":{"type":"boolean","default":false,"description":"The client lost its ticket before this request."},
        "values":{"type":"object","maxProperties":2,"additionalProperties":{"type":"string","maxLength":256},"description":"What the request carries under each value name of the flow."},
        "client":{"type":"integer","minimum":0,"maximum":3,"default":0,"description":"Which simulated client sends the request. A journey that another client continues is refused as actor when the flow has a pin."}}});
    add(
        "post",
        "/flows/simulate",
        "Run a script of synthetic requests through one flow of a KDL policy as an editor. Nothing is stored or sent.",
        true,
        request(
            json!({"text":s,"flow":{"type":"string","maxLength":48,"description":"The id of a flow in the text."},
                "script":{"type":"array","minItems":1,"maxItems":64,"items":staged}}),
            &["text", "flow", "script"],
            json!({"text":FLOW_POLICY,"flow":"checkout","script":[{"step":"submit"},{"step":"start"},{"step":"submit","status":200,"wait_s":30,"fresh":false}]}),
        ),
        json!({"flow":"checkout","expires_s":900,"outcomes":[
            {"step":"submit","verdict":"reject","cause":"no-journey","completed":false,"done":[],"ended":false,"expired":false,"strikes":0,"locked":false},
            {"step":"start","verdict":"start","cause":null,"completed":true,"done":["start"],"ended":false,"expired":false,"strikes":0,"locked":false},
            {"step":"submit","verdict":"pass","cause":null,"completed":true,"done":["start","submit"],"ended":true,"expired":false,"strikes":0,"locked":false}]}),
    );
    add(
        "post",
        "/flows/suggest",
        "Suggest a flow from the stored traffic as an editor. Reads at most the newest 50000 requests, stores nothing and names no client address.",
        true,
        request(
            json!({"last":{"type":"integer","minimum":1,"maximum":1440,"description":"Minutes of history to read."}}),
            &["last"],
            json!({"last":60}),
        ),
        json!({"events":120,"clients":12,"routes":[{"id":"checkout-start","requests":60,"clients":12}],
            "hops":[{"from":"checkout-start","to":"checkout-confirm","clients":9,"requests":30,"median_gap_s":12}],
            "proposal":"flow \"suggested\" {\n    mode \"shadow\"\n}\n"}),
    );
    add(
        "post",
        "/behavior/order",
        "Learn the usual order of the routes from the stored traffic as an editor: with which routes the clients start a visit and which they ask for after which. Reads at most the newest 50000 requests, stores nothing, changes no policy and names no client address. A client that the gateway refused in the period teaches nothing. The answer has a proposal of the `order` node of the behavior block, and a replay of the proposal and of the order that the policy has: how many requests were in order and how many clients the signal `unusual-order` would have seen, counted with the code of the proxy.",
        true,
        request(
            json!({"last":{"type":"integer","minimum":1,"maximum":1440,"description":"Minutes of history to read."},
                "clients":{"type":"integer","minimum":1,"maximum":1000,"description":"The fewest clients that a start or a hop of the proposal has. 3 when left out."},
                "text":{"type":"string","description":"A policy as KDL to read the routes and the order from. The active policy when left out."}}),
            &["last"],
            json!({"last":1440}),
        ),
        json!({"events":1200,"clients":80,"left_out":2,"least":3,
            "routes":[{"id":"catalog","requests":640,"clients":78,"starts":21}],
            "hops":[{"from":"catalog","to":"item","clients":61,"requests":310,"kept":true}],
            "proposal":{"gap":"10m","first":["home","catalog"],"after":[{"route":"catalog","next":["catalog","item"]}]},
            "replay":{"proposal":{"usual":1180,"unusual":12,"seen":0,"refused_seen":2,
                "strays":[{"route":"export","clients":2,"requests":12}]},"now":null}}),
    );
    add(
        "get",
        "/packs",
        "List the rule packs of this build: the files of the folder `rules`, each with its rules, what a rule matches, whether it acts or records, and the rule as text for a policy. A policy runs a pack with a `packs` block.",
        true,
        Value::Null,
        crate::packs::example(),
    );
    let (domains, domain) = crate::api::domains_example();
    add(
        "get",
        "/domains",
        "List the domains of the active policy, the routes of each and the numbers of the last 24 hours. A domain is the set of routes with the same host, and `_any` stands for the routes without one.",
        true,
        Value::Null,
        domains,
    );
    add(
        "get",
        "/domains/{name}",
        "Read one domain of the active policy, with its top reasons and its latest blocked requests",
        true,
        Value::Null,
        domain,
    );
    add(
        "get",
        "/versions",
        "List up to 200 published versions",
        true,
        Value::Null,
        json!({"versions":[]}),
    );
    add(
        "get",
        "/versions/{id}",
        "Read a version by sequence",
        true,
        Value::Null,
        json!({"version":version}),
    );
    add(
        "get",
        "/proposals",
        "List up to 100 proposals",
        true,
        Value::Null,
        json!({"proposals":[]}),
    );
    add(
        "get",
        "/proposals/{id}",
        "Read a proposal and its base, with the warnings of now for names that no proxy declares",
        true,
        Value::Null,
        json!({"proposal":proposal,"base":version,"warnings":[]}),
    );
    add(
        "post",
        "/proposals",
        "Propose a change as an editor (write scope)",
        true,
        request(
            json!({"base":n,"summary":{"type":"string","maxLength":200},"text":s,
                "settings":{"type":"object","description":"The upstreams of the proxies that become active with the policy. Left out, those of the active version stay. An empty list takes them away. Addresses must be inside the networks of the admin server file.",
                    "properties":{"upstreams":{"type":"array","maxItems":256,"items":{"type":"object","required":["name","address"],
                        "properties":{"name":{"type":"string","maxLength":64},"address":{"type":"string","description":"An IP address and a port, such as 10.0.0.5:8080."},"honeypot":{"type":"boolean"}}}}}}}),
            &["base", "summary", "text"],
            json!({"base":1,"summary":"Update","text":POLICY}),
        ),
        json!({"proposal":proposal,"warnings":[]}),
    );
    add(
        "post",
        "/proposals/{id}/approve",
        "Approve another person's proposal as an approver",
        false,
        note(),
        json!({"sequence":2}),
    );
    add(
        "post",
        "/proposals/{id}/reject",
        "Reject a proposal as an approver",
        false,
        note(),
        json!({}),
    );
    add(
        "post",
        "/proposals/{id}/withdraw",
        "Withdraw your own proposal",
        false,
        Value::Null,
        json!({}),
    );
    add(
        "get",
        "/audit",
        "Read admin actions, newest first, as JSON, CSV or JSON lines",
        true,
        Value::Null,
        json!({"entries":[],"truncated":false}),
    );
    add(
        "get",
        "/openapi.json",
        "Read this API description",
        true,
        Value::Null,
        json!({"openapi":"3.1.0","info":{"title":"Arkgate admin API","version":"1"},"paths":{}}),
    );
    let query = |name: &str, kind: &str, text: &str| json!({"name":name,"in":"query","required":false,"description":text,"schema":{"type":kind}});
    doc["paths"]["/audit"]["get"]["parameters"] = json!([
        query("from", "integer", "Entries at or after this time, in seconds since 1970"),
        query("to", "integer", "Entries at or before this time, in seconds since 1970"),
        query("actor", "string", "The account that acted, as written in the log"),
        query("action", "string", "One action, as written in the log, for example member-create"),
        query("q", "string", "A word that one visible field holds, without regard to case"),
        {"name":"limit","in":"query","required":false,"description":"The most entries, 1 to 10000, 200 without it","schema":{"type":"integer","minimum":1,"maximum":10000}},
        {"name":"format","in":"query","required":false,"description":"json, or a file in csv or ndjson with Content-Disposition attachment. The same fields are visible in every format. A cell of the CSV that starts with = + - @ a tab or a carriage return gets a single quote in front.","schema":{"type":"string","enum":["json","csv","ndjson"]}}
    ]);
    doc["paths"]["/audit"]["get"]["responses"]["200"]["content"]["text/csv"] =
        json!({"schema":{"type":"string"}});
    doc["paths"]["/audit"]["get"]["responses"]["200"]["content"]["application/x-ndjson"] =
        json!({"schema":{"type":"string"}});
    doc["paths"]["/flows/simulate"]["post"]["description"] = json!(
        "The simulated client keeps its ticket until `fresh` drops it, so after the life of a journey its requests are refused as `expired` until an entry step succeeds, while a real browser drops the cookie at its Max-Age and is then refused as `no-journey`."
    );
    doc
}

#[cfg(test)]
pub fn check(request: &crate::api::Request, reply: &crate::api::Reply) {
    use std::sync::LazyLock;
    static DOC: LazyLock<Value> = LazyLock::new(document);
    // A file is described by its type, not by a schema of JSON.
    if reply.file.is_some() {
        return;
    }
    let path = request.path.trim_start_matches("/api/v1");
    let mut parts: Vec<_> = path.split('/').collect();
    if parts.len() > 2 {
        match parts[1] {
            "destinations" if parts[2] == "stream" => (),
            "versions" | "proposals" | "tokens" | "sessions" | "webhooks" | "alerts"
            | "destinations" => parts[2] = "{id}",
            "accounts" | "groups" | "members" | "domains" => parts[2] = "{name}",
            _ => (),
        }
    }
    let op = &DOC["paths"][parts.join("/")][request.method.to_lowercase()];
    if op.is_null() {
        assert!(reply.status >= 400);
        return;
    }
    let code = reply.status.to_string();
    let mut answer = &op["responses"][&code];
    if let Some(reference) = answer["$ref"].as_str() {
        answer = DOC.pointer(&reference[1..]).unwrap();
    }
    let schema = &answer["content"]["application/json"]["schema"];
    validate(&DOC, schema, &reply.body, path);
}

#[cfg(test)]
fn validate(doc: &Value, schema: &Value, value: &Value, path: &str) {
    if let Some(reference) = schema["$ref"].as_str() {
        return validate(doc, doc.pointer(&reference[1..]).unwrap(), value, path);
    }
    if let Some(keys) = schema["required"].as_array() {
        for key in keys {
            let name = key.as_str().unwrap();
            assert!(value.get(name).is_some(), "{path} lacks {name}");
        }
    }
    if let Some(map) = value.as_object() {
        for (field, v) in map {
            if let Some(property) = schema["properties"]
                .get(field)
                .or_else(|| schema.get("additionalProperties"))
            {
                validate(doc, property, v, field);
            }
        }
    }
    if let Some(items) = schema.get("items") {
        for item in value.as_array().unwrap() {
            validate(doc, items, item, path);
        }
    }
    if let Some(choices) = schema["enum"].as_array() {
        assert!(choices.contains(value), "{path}");
    }
    if let Some(kind) = schema.get("type") {
        let fits = |k: &Value| match k.as_str().unwrap() {
            "array" => value.is_array(),
            "object" => value.is_object(),
            "string" => value.is_string(),
            "boolean" => value.is_boolean(),
            "integer" => value.is_u64(),
            "number" => value.is_number(),
            "null" => value.is_null(),
            _ => false,
        };
        assert!(
            kind.as_array()
                .map_or_else(|| fits(kind), |types| types.iter().any(fits)),
            "{path}"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn router_and_description_agree() {
        // Read the actual match arms. An independent hand-written list of
        // routes would miss additions to both this file and the list.
        let source = include_str!("api.rs");
        assert!(source.contains(r#"("POST", "/api/v1/session")"#));
        let mut routes = BTreeSet::from([("post".to_owned(), "/session".to_owned())]);
        let router = source
            .split_once("(request.method.as_str(), parts) {")
            .unwrap()
            .1
            .split_once("_ => Err(")
            .unwrap()
            .0;
        // Ignore layout: rustfmt wraps longer alternatives across lines.
        let compact: String = router.split_whitespace().collect();
        for pattern in compact.split("]").filter_map(|prefix| {
            let (methods, parts) = prefix.rsplit_once(",[")?;
            let (_, methods) = methods.rsplit_once("(\"")?;
            Some((methods, parts))
        }) {
            let (methods, rest) = pattern;
            let mut paths = vec![String::new()];
            for part in rest.trim_end_matches(',').split(',') {
                let choices: Vec<_> = if let Some((_, options)) = part.split_once("@(") {
                    options
                        .trim_end_matches(')')
                        .split('|')
                        .map(|v| v.trim_matches('"'))
                        .collect()
                } else if part.starts_with('"') {
                    vec![part.trim_matches('"')]
                } else if part == "name" {
                    vec!["{name}"]
                } else {
                    vec!["{id}"]
                };
                paths = paths
                    .iter()
                    .flat_map(|base| choices.iter().map(move |choice| format!("{base}/{choice}")))
                    .collect();
            }
            for method in methods.split('|') {
                for path in &paths {
                    routes.insert((method.trim_matches('"').to_lowercase(), path.clone()));
                }
            }
        }
        let doc = document();
        let mut described = BTreeSet::new();
        for (path, ops) in doc["paths"].as_object().unwrap() {
            for (method, op) in ops.as_object().unwrap() {
                assert!(op["summary"].is_string());
                assert!(op["responses"]["401"]["$ref"].is_string());
                described.insert((method.clone(), path.clone()));
            }
        }
        assert_eq!(routes, described);
    }
}
