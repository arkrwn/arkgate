//! OpenAPI contract for the JSON admin API. Examples are synthetic.
use serde_json::{Value, json};

const POLICY: &str = "schema-version 1\nroute \"app\" { match path-prefix=\"/\"; upstream \"app\"; on-engine-error \"fail-closed\" }\n";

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
            "mode":s,"entity":s,
            "scores":{"type":"object","additionalProperties":n},
            "stage":behavior_stage,
            "signals":{"type":"array","items":behavior_signal}
        }
    });
    let event = object(
        json!({
            "timestamp":n,"request_id":n,"trace":optional,"trace_context":optional,"replica":s,"weight":{"type":"number","exclusiveMinimum":0},
            "policy":s,"mode":s,"method":s,"protocol":s,"host":optional,"path":optional,
            "user_agent":optional,"origin":optional,"referer":optional,
            "headers":{"type":"object","additionalProperties":s},"country":optional,"asn":nullable,
            "route":optional,"peer":s,"ingress":optional,"client":s,"identity_discarded":{"type":"boolean"},
            "decision":s,"reasons":strings,"shadow_reasons":strings,"matched":strings,"score":nullable,
            "behavior":behavior,
            "engine_us":n,"total_us":n,"status":n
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
            ("post", "/proposals" | "/tokens" | "/webhooks" | "/alerts") => "201",
            ("post", "/webhooks/{id}/test") => "202",
            _ => "200",
        };
        let mut op =
            json!({"summary":summary,"security":security,"responses":{(code):response(&example)}});
        for err in [
            "400", "401", "403", "404", "408", "409", "413", "415", "422", "429", "500", "503",
        ] {
            op["responses"][err] = json!({"$ref":format!("#/components/responses/{err}")});
        }
        let text = ["/tokens/", "/sessions/", "/webhooks/", "/alerts/"]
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
        json!({"name":"alex","roles":["editor"],"groups":["oncall"],"permissions":["read","propose","notify"],"csrf":"example","local":true}),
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
        "Read the settings of the process file as an admin. A file with a secret shows its path only.",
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
        "/accounts",
        "List the local accounts as an admin",
        false,
        Value::Null,
        json!({"accounts":[{"name":"ben","roles":["editor"],"groups":["oncall"],"changed":1800000000}]}),
    );
    let held = json!({"type":"array","items":{"type":"string","enum":["propose","approve","notify","settings"]}});
    add(
        "get",
        "/groups",
        "List the groups of your own making and the built-in ones as an admin",
        false,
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
        "Compile and test KDL as an editor",
        true,
        request(json!({"text":s}), &["text"], json!({"text":POLICY})),
        json!({"hash":"example","model":{}}),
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
        "Read a proposal and its base",
        true,
        Value::Null,
        json!({"proposal":proposal,"base":version}),
    );
    add(
        "post",
        "/proposals",
        "Propose a change as an editor (write scope)",
        true,
        request(
            json!({"base":n,"summary":{"type":"string","maxLength":200},"text":s,
                "settings":{"type":"object","description":"The upstreams of the proxies that become active with the policy. Left out, those of the active version stay. An empty list takes them away. Addresses must be inside the networks of the admin role file.",
                    "properties":{"upstreams":{"type":"array","maxItems":256,"items":{"type":"object","required":["name","address"],
                        "properties":{"name":{"type":"string","maxLength":64},"address":{"type":"string","description":"An IP address and a port, such as 10.0.0.5:8080."},"honeypot":{"type":"boolean"}}}}}}}),
            &["base", "summary", "text"],
            json!({"base":1,"summary":"Update","text":POLICY}),
        ),
        json!({"proposal":proposal}),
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
        "Read the latest 200 admin actions",
        true,
        Value::Null,
        json!({"entries":[]}),
    );
    add(
        "get",
        "/openapi.json",
        "Read this API description",
        true,
        Value::Null,
        json!({"openapi":"3.1.0","info":{"title":"Arkgate admin API","version":"1"},"paths":{}}),
    );
    doc
}

#[cfg(test)]
pub fn check(request: &crate::api::Request, reply: &crate::api::Reply) {
    use std::sync::LazyLock;
    static DOC: LazyLock<Value> = LazyLock::new(document);
    let path = request.path.trim_start_matches("/api/v1");
    let mut parts: Vec<_> = path.split('/').collect();
    if parts.len() > 2 {
        match parts[1] {
            "versions" | "proposals" | "tokens" | "sessions" | "webhooks" | "alerts" => {
                parts[2] = "{id}"
            }
            "accounts" | "groups" => parts[2] = "{name}",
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
            .split_once("parts.as_slice()) {")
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
