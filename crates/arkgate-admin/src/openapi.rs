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
                Value::String(_) => json!({"type":"string"}),
                Value::Number(_) => json!({"type":"integer"}),
                _ => json!({}),
            };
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

pub fn document() -> Value {
    let mut doc = json!({
        "openapi":"3.1.0",
        "info":{"title":"Arkgate admin API","version":"1","description":"HTTPS only. Browser writes require a matching Origin and X-Arkgate-Token from the session, except sign-in which needs only Origin. Bearer tokens are limited to 60 requests per minute."},
        "servers":[{"url":"/api/v1"}],
        "components":{"securitySchemes":{
            "session":{"type":"apiKey","in":"cookie","name":super::api::COOKIE},
            "csrf":{"type":"apiKey","in":"header","name":"X-Arkgate-Token"},
            "token":{"type":"http","scheme":"bearer"}
        },"responses":{}},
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
        let code = if method == "post" && matches!(path, "/proposals" | "/tokens") {
            "201"
        } else {
            "200"
        };
        let mut op =
            json!({"summary":summary,"security":security,"responses":{(code):response(&example)}});
        for err in [
            "400", "401", "403", "404", "408", "409", "413", "415", "422", "429", "500", "503",
        ] {
            op["responses"][err] = json!({"$ref":format!("#/components/responses/{err}")});
        }
        if path.contains("{id}") {
            let schema = if path.starts_with("/tokens/") {
                json!({"type":"string"})
            } else {
                json!({"type":"integer","minimum":1})
            };
            op["parameters"] = json!([{"name":"id","in":"path","required":true,"schema":schema,"example":if path.starts_with("/tokens/"){json!("abcd")}else{json!(1)}}]);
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
    let session = json!({"name":"alex","roles":["editor"],"csrf":"example"});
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
        session.clone(),
    );
    add(
        "get",
        "/session",
        "Read your session and CSRF token",
        false,
        Value::Null,
        session,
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
    let filter = object(
        json!({"field":s,"op":{"enum":["is","is_not","contains","not_contains","starts_with","not_starts_with","at_least","at_most"]},"values":{"type":"array","minItems":1,"maxItems":50,"items":{"type":"string","maxLength":512}}}),
        &["field", "op", "values"],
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
        json!({"step":30,"first":0,"last":3570,"from":0,"to":3600,"total":0,"stored":0,"oldest":null,"decisions":[],"groups":[],"top":{},"inspection_ms":null,"rows":[]}),
    );
    add(
        "get",
        "/policy",
        "Read the active policy",
        true,
        Value::Null,
        json!({"version":version,"model":{}}),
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
            json!({"base":n,"summary":{"type":"string","maxLength":200},"text":s}),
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
    if matches!(parts.get(1), Some(&"versions" | &"proposals" | &"tokens")) && parts.len() > 2 {
        parts[2] = "{id}";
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
    for key in schema["required"].as_array().expect("undocumented status") {
        let name = key.as_str().unwrap();
        let value = reply
            .body
            .get(name)
            .unwrap_or_else(|| panic!("{path} lacks {name}"));
        let kind = &schema["properties"][name]["type"];
        let fits = |k: &Value| match k.as_str().unwrap() {
            "array" => value.is_array(),
            "object" => value.is_object(),
            "string" => value.is_string(),
            "integer" => value.is_u64(),
            "number" => value.is_number(),
            "null" => value.is_null(),
            _ => false,
        };
        assert!(
            kind.as_array()
                .map_or_else(|| fits(kind), |types| types.iter().any(fits)),
            "{path} {name}"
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
        for line in router
            .lines()
            .map(str::trim)
            .filter(|l| l.starts_with("(\""))
        {
            let (methods, pattern) = line.split_once(", [").expect("router pattern");
            let parts = pattern.split_once(']').unwrap().0.split(", ");
            let path = parts
                .map(|p| {
                    if p.starts_with('"') {
                        p.trim_matches('"')
                    } else {
                        "{id}"
                    }
                })
                .collect::<Vec<_>>()
                .join("/");
            for method in methods[1..].split(" | ") {
                routes.insert((method.trim_matches('"').to_lowercase(), format!("/{path}")));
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
