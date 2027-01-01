//! Translation of an OpenAPI 3.0 or 3.1 document in JSON form.
//! Experimental.
//!
//! Pure: bytes go in, route blocks, schema files and a report come out.
//! Nothing is fetched and no `$ref` leaves the document. Text of the source
//! reaches the output only after it was checked: a route path and a
//! parameter name are written only when they use a small set of characters,
//! and names in the report are cut and stripped of anything else.
//!
//! What is checked at the gate is what the engine can check: the method, the
//! path (exact, or a prefix where the template has a parameter), required
//! query parameters and headers (a rule that answers `400` when one is
//! missing) and the body of `application/json` as the subset of JSON Schema
//! that [`crate::compile`] reads. Everything else is listed in the report and
//! is not checked. A keyword that is dropped makes a check looser, never
//! stricter, and the report names it.

use serde::Serialize;
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// Largest document that is read.
pub const MAX_BYTES: usize = 4 << 20;
/// Most operations of one document.
pub const MAX_OPERATIONS: usize = 1024;
/// Most entries of one report. More are counted and not listed.
pub const MAX_ENTRIES: usize = 4096;
/// Most schema nodes that one operation expands, `$ref`s included.
const MAX_NODES: usize = 5000;
/// Most bytes of text (enum values, patterns, property names, required
/// names) that one operation expands, `$ref`s included.
const MAX_OPERATION_BYTES: usize = 256 << 10;
/// Most bytes of all schema files together.
const MAX_TOTAL_BYTES: usize = 4 << 20;
/// Deepest nesting of a schema that is written. The compiler allows 32.
const MAX_DEPTH: usize = 30;
/// Deepest chain of `$ref`s.
const MAX_REF_DEPTH: usize = 16;
/// Longest path that becomes a route.
const MAX_PATH_BYTES: usize = 512;

/// Why a document was refused as a whole. No variant carries source text.
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    TooLarge,
    /// The message of the JSON reader with its line and column.
    Syntax(String),
    /// Not an object with `openapi` 3.0.x or 3.1.x and `paths`.
    NotOpenApi3,
    TooManyOperations,
    /// The upstream name or the largest body is not usable.
    BadOption,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge => write!(f, "the file is larger than {MAX_BYTES} bytes"),
            Self::Syntax(problem) => write!(f, "the file is not readable JSON: {problem}"),
            Self::NotOpenApi3 => f.write_str(
                "the file is not an object with `openapi` 3.0.x or 3.1.x and a `paths` object, \
                 and only the JSON form is read",
            ),
            Self::TooManyOperations => write!(f, "more than {MAX_OPERATIONS} operations"),
            Self::BadOption => f.write_str(
                "the upstream name is 1 to 64 characters of a-z, 0-9, `.`, `_` and `-`, \
                 and the body limit is 1 to 1048576",
            ),
        }
    }
}

/// What the caller chooses.
#[derive(Debug, Clone)]
pub struct Options {
    /// The `upstream` of every route.
    pub upstream: String,
    /// The `max-bytes` of every body block.
    pub max_body_bytes: u64,
}

/// One thing that the report says.
#[derive(Debug, Serialize)]
pub struct Entry {
    /// A fixed word, see [`CODES`].
    pub code: &'static str,
    /// `METHOD /path` of the operation, cut and cleaned.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operation: Option<String>,
    /// A keyword, a name or a place in the document, cut and cleaned.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// The codes of the report. The first word is what happens.
pub const CODES: [&str; 29] = [
    "route-written",
    "route-skipped",
    "path-template-widened",
    "path-template-too-broad",
    "path-not-expressible",
    "route-shadowed",
    "parameter-required-checked",
    "parameter-name-not-expressible",
    "parameter-schema-not-checked",
    "path-parameters-not-checked",
    "cookie-parameter-not-checked",
    "parameter-content-not-checked",
    "body-checked",
    "body-not-checked",
    "content-type-not-checked",
    "required-body-not-enforced",
    "schema-keyword-not-supported",
    "schema-keyword-dropped",
    "schema-became-any",
    "schema-too-deep",
    "schema-too-large",
    "ref-not-local",
    "ref-not-found",
    "ref-recursive",
    "type-inferred",
    "security-not-translated",
    "webhooks-not-translated",
    "callbacks-not-translated",
    "path-item-ref-not-followed",
];

#[derive(Debug, Serialize, Default)]
pub struct Summary {
    pub operations: usize,
    pub routes: usize,
    pub skipped: usize,
    pub bodies_checked: usize,
    /// Entries that did not fit into the report.
    pub entries_not_listed: usize,
}

#[derive(Debug, Serialize)]
pub struct Report {
    pub openapi: String,
    pub summary: Summary,
    pub entries: Vec<Entry>,
}

/// The result of a translation.
#[derive(Debug)]
pub struct Output {
    /// A policy file in KDL: `schema-version 1` and the routes.
    pub policy: String,
    /// Schema files, by path relative to the policy file.
    pub schemas: Vec<(String, Vec<u8>)>,
    pub report: Report,
}

/// Cuts a name of the source and keeps only plain characters.
fn tame(text: &str, max: usize) -> String {
    text.chars()
        .take(max)
        .map(|c| {
            if c.is_ascii_alphanumeric() || " _.-/{}:~#$@[]".contains(c) {
                c
            } else {
                '?'
            }
        })
        .collect()
}

fn slug(text: &str, max: usize) -> String {
    let mut out = String::new();
    for c in text.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
        } else if !out.ends_with('-') && !out.is_empty() {
            out.push('-');
        }
        if out.len() >= max {
            break;
        }
    }
    out.trim_end_matches('-').to_owned()
}

/// A KDL string. Every character that could end it or start a line is
/// escaped, so a value can never become a part of the file.
fn quote(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if c.is_control() => out.push_str(&format!("\\u{{{:x}}}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

const METHODS: [&str; 8] = [
    "get", "put", "post", "delete", "options", "head", "patch", "trace",
];

/// Annotations never change what is valid.
const ANNOTATIONS: [&str; 9] = [
    "title",
    "description",
    "example",
    "examples",
    "default",
    "deprecated",
    "externalDocs",
    "$comment",
    "xml",
];

struct Translator<'a> {
    doc: &'a Value,
    report: Vec<Entry>,
    not_listed: usize,
    /// Nodes expanded by the schema that is being converted.
    nodes: usize,
    /// Bytes of text that the schema being converted holds so far.
    bytes: usize,
    /// Bytes of the schema files that were kept.
    total: usize,
    stack: Vec<String>,
}

pub fn translate(source: &[u8], options: &Options) -> Result<Output, Error> {
    if source.len() > MAX_BYTES {
        return Err(Error::TooLarge);
    }
    if !crate_name_ok(&options.upstream) || !(1..=(1 << 20)).contains(&options.max_body_bytes) {
        return Err(Error::BadOption);
    }
    let doc: Value =
        serde_json::from_slice(source).map_err(|error| Error::Syntax(error.to_string()))?;
    let version = doc.get("openapi").and_then(Value::as_str).unwrap_or("");
    let paths = doc.get("paths").and_then(Value::as_object);
    if !(version.starts_with("3.0.") || version.starts_with("3.1.")) || paths.is_none() {
        return Err(Error::NotOpenApi3);
    }
    let Some(paths) = paths else {
        return Err(Error::NotOpenApi3);
    };
    let mut t = Translator {
        doc: &doc,
        report: Vec::new(),
        not_listed: 0,
        nodes: 0,
        bytes: 0,
        total: 0,
        stack: Vec::new(),
    };
    let mut summary = Summary::default();
    for (key, what) in [
        ("security", "security-not-translated"),
        ("webhooks", "webhooks-not-translated"),
    ] {
        if doc.get(key).is_some_and(|v| !v.is_null()) {
            t.add(code(what), None, None);
        }
    }

    // Collect the operations in a fixed order: by path, then by method.
    let mut found = Vec::new();
    for (path, item) in paths {
        let Some(item) = item.as_object() else {
            t.add(
                code("path-item-ref-not-followed"),
                Some(&tame(path, 120)),
                Some("not an object"),
            );
            continue;
        };
        // A path item that is a `$ref` is not followed: its operations are
        // not translated, and the report says so.
        if item.contains_key("$ref") {
            t.add(
                code("path-item-ref-not-followed"),
                Some(&tame(path, 120)),
                None,
            );
        }
        for method in METHODS {
            if let Some(operation) = item.get(method).and_then(Value::as_object) {
                found.push((path.as_str(), method, item, operation));
            }
        }
    }
    if found.len() > MAX_OPERATIONS {
        return Err(Error::TooManyOperations);
    }
    summary.operations = found.len();

    let mut routes: Vec<Route> = Vec::new();
    let mut ids: BTreeSet<String> = BTreeSet::new();
    let mut schemas = Vec::new();
    for (path, method, item, operation) in found {
        let label = format!("{} {}", method.to_ascii_uppercase(), tame(path, 120));
        if operation.get("callbacks").is_some() {
            t.add(code("callbacks-not-translated"), Some(&label), None);
        }
        let Some(place) = place(path) else {
            t.add(code("path-not-expressible"), Some(&label), None);
            t.add(code("route-skipped"), Some(&label), None);
            summary.skipped += 1;
            continue;
        };
        if place.prefix_only && place.path == "/" {
            t.add(code("path-template-too-broad"), Some(&label), None);
            t.add(code("route-skipped"), Some(&label), None);
            summary.skipped += 1;
            continue;
        }
        if route_taken(&routes, method, &place) {
            t.add(code("route-shadowed"), Some(&label), None);
            t.add(code("route-skipped"), Some(&label), None);
            summary.skipped += 1;
            continue;
        }
        if place.prefix_only {
            t.add(
                code("path-template-widened"),
                Some(&label),
                Some(&tame(&place.path, 120)),
            );
        }
        let base = operation
            .get("operationId")
            .and_then(Value::as_str)
            .map(|id| slug(id, 48))
            .filter(|id| !id.is_empty())
            .unwrap_or_else(|| slug(&format!("{method} {path}"), 48));
        let base = if base.is_empty() {
            method.to_owned()
        } else {
            base
        };
        let mut id = base.clone();
        let mut n = 1;
        while !ids.insert(id.clone()) {
            n += 1;
            id = format!("{base}-{n}");
        }

        let rules = t.parameters(&label, &id, item, operation);
        let body = t.body(&label, operation, options.max_body_bytes);
        let schema_path = body.as_ref().and_then(|b| b.schema.as_ref()).map(|schema| {
            let path = format!("schemas/{id}.json");
            let mut bytes = serde_json::to_vec_pretty(schema).unwrap_or_default();
            bytes.push(b'\n');
            schemas.push((path.clone(), bytes));
            path
        });
        if body.is_some() {
            summary.bodies_checked += 1;
        }
        routes.push(Route {
            id,
            method,
            place,
            rules,
            body_bytes: body.map(|_| options.max_body_bytes),
            schema_path,
        });
        summary.routes += 1;
        t.add(code("route-written"), Some(&label), None);
    }

    // Exact paths first, then prefixes with the longest first.
    routes.sort_by(|a, b| {
        (
            a.place.prefix_only,
            std::cmp::Reverse(a.place.path.len()),
            &a.id,
        )
            .cmp(&(
                b.place.prefix_only,
                std::cmp::Reverse(b.place.path.len()),
                &b.id,
            ))
    });
    let mut policy = String::from(
        "// Written by `arkgate import-openapi`. Experimental, see docs/config-kdl.md.\n\
         // Read the report: it lists what is not checked.\n\nschema-version 1\n",
    );
    for route in &routes {
        route.write(&mut policy, &options.upstream);
    }
    summary.entries_not_listed = t.not_listed;
    Ok(Output {
        policy,
        schemas,
        report: Report {
            openapi: tame(version, 16),
            summary,
            entries: t.report,
        },
    })
}

fn crate_name_ok(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name.as_bytes()[0].is_ascii_alphanumeric()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// The word of [`CODES`] for a literal, so that a typo does not compile
/// into a report that nobody can look up.
fn code(word: &'static str) -> &'static str {
    debug_assert!(CODES.contains(&word));
    word
}

/// Where a route matches.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Place {
    /// The exact path, or the prefix before the first parameter.
    path: String,
    prefix_only: bool,
}

/// What the route matcher can express for a path of the document.
fn place(path: &str) -> Option<Place> {
    if !path.starts_with('/')
        || path.len() > MAX_PATH_BYTES
        || path.contains("//")
        || !path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/_.~-{}".contains(&b))
    {
        return None;
    }
    // A segment is written as a template when it has a brace. Braces must
    // pair up inside one segment.
    let mut prefix = String::new();
    let mut templated = false;
    for segment in path.split('/').skip(1) {
        let opens = segment.matches('{').count();
        let closes = segment.matches('}').count();
        if opens != closes || (opens > 0 && !segment.contains('}')) {
            return None;
        }
        if opens > 0 {
            templated = true;
            break;
        }
        prefix.push('/');
        prefix.push_str(segment);
    }
    if !templated {
        return Some(Place {
            path: path.to_owned(),
            prefix_only: false,
        });
    }
    if prefix.is_empty() {
        prefix.push('/');
    }
    Some(Place {
        path: prefix,
        prefix_only: true,
    })
}

fn route_taken(routes: &[Route], method: &str, place: &Place) -> bool {
    routes
        .iter()
        .any(|r| r.method == method && r.place == *place)
}

struct Route {
    id: String,
    method: &'static str,
    place: Place,
    rules: Vec<RuleText>,
    body_bytes: Option<u64>,
    schema_path: Option<String>,
}

struct RuleText {
    id: String,
    /// `query` or `header`, and the name.
    kind: &'static str,
    name: String,
}

impl Route {
    fn write(&self, out: &mut String, upstream: &str) {
        let key = if self.place.prefix_only {
            "path-prefix"
        } else {
            "path"
        };
        out.push_str(&format!("\nroute {} {{\n", quote(&self.id)));
        out.push_str(&format!(
            "    match method={} {key}={}\n",
            quote(&self.method.to_ascii_uppercase()),
            quote(&self.place.path)
        ));
        out.push_str(&format!("    upstream {}\n", quote(upstream)));
        out.push_str("    on-engine-error \"fail-closed\"\n");
        if let Some(bytes) = self.body_bytes {
            out.push_str("\n    body content-type=\"application/json\" {\n");
            out.push_str(&format!("        max-bytes {bytes}\n"));
            out.push_str("        max-inspect-time \"5ms\"\n");
            out.push_str("        on-oversize \"block\" status=413\n");
            out.push_str("        on-unparseable \"block\" status=400\n");
            if let Some(path) = &self.schema_path {
                out.push_str(&format!("        schema {}\n", quote(path)));
            }
            out.push_str("    }\n");
        }
        for rule in &self.rules {
            out.push_str(&format!("\n    rule {} {{\n", quote(&rule.id)));
            out.push_str(&format!(
                "        when {{ {} {} absent=#true }}\n",
                rule.kind,
                quote(&rule.name)
            ));
            let reason = if rule.kind == "query" {
                "OPENAPI_MISSING_QUERY"
            } else {
                "OPENAPI_MISSING_HEADER"
            };
            out.push_str(&format!(
                "        action \"block\" status=400 reason=\"{reason}\"\n    }}\n"
            ));
        }
        out.push_str("}\n");
    }
}

struct Body {
    /// The converted schema, or none when the body is only checked for its
    /// media type and for being JSON.
    schema: Option<Value>,
}

impl<'a> Translator<'a> {
    fn add(&mut self, code: &'static str, operation: Option<&str>, detail: Option<&str>) {
        if self.report.len() >= MAX_ENTRIES {
            self.not_listed += 1;
            return;
        }
        self.report.push(Entry {
            code,
            operation: operation.map(str::to_owned),
            detail: detail.map(str::to_owned),
        });
    }

    /// Follows a local `$ref`, a few levels at most.
    fn resolve(&mut self, mut value: &'a Value, label: &str) -> Option<&'a Value> {
        let doc = self.doc;
        for _ in 0..MAX_REF_DEPTH {
            let Some(reference) = value.get("$ref").and_then(Value::as_str) else {
                return Some(value);
            };
            let Some(pointer) = reference.strip_prefix('#') else {
                self.add(code("ref-not-local"), Some(label), None);
                return None;
            };
            match doc.pointer(pointer) {
                Some(found) => value = found,
                None => {
                    self.add(
                        code("ref-not-found"),
                        Some(label),
                        Some(&tame(reference, 80)),
                    );
                    return None;
                }
            }
        }
        self.add(code("ref-recursive"), Some(label), None);
        None
    }

    /// The rules for required query parameters and headers.
    fn parameters(
        &mut self,
        label: &str,
        route: &str,
        item: &'a Map<String, Value>,
        operation: &'a Map<String, Value>,
    ) -> Vec<RuleText> {
        // The operation overrides the path item by place and name.
        let mut merged: BTreeMap<(String, String), &'a Map<String, Value>> = BTreeMap::new();
        for list in [item.get("parameters"), operation.get("parameters")] {
            let Some(list) = list.and_then(Value::as_array) else {
                continue;
            };
            for raw in list.iter().take(256) {
                let Some(param) = self.resolve(raw, label).and_then(Value::as_object) else {
                    continue;
                };
                let place = param.get("in").and_then(Value::as_str).unwrap_or("");
                let name = param.get("name").and_then(Value::as_str).unwrap_or("");
                merged.insert((place.to_owned(), name.to_owned()), param);
            }
        }
        let mut rules = Vec::new();
        let mut path_params = 0usize;
        for ((place, name), param) in &merged {
            let required = param.get("required").and_then(Value::as_bool) == Some(true);
            if param.contains_key("content") {
                self.add(
                    code("parameter-content-not-checked"),
                    Some(label),
                    Some(&tame(name, 64)),
                );
            }
            if let Some(schema) = param.get("schema").and_then(Value::as_object)
                && schema.keys().any(|k| {
                    k != "type" && !ANNOTATIONS.contains(&k.as_str()) && !k.starts_with("x-")
                })
            {
                self.add(
                    code("parameter-schema-not-checked"),
                    Some(label),
                    Some(&tame(&format!("{place}:{name}"), 80)),
                );
            }
            match place.as_str() {
                "path" => path_params += 1,
                "cookie" => self.add(
                    code("cookie-parameter-not-checked"),
                    Some(label),
                    Some(&tame(name, 64)),
                ),
                "query" | "header" if required => {
                    let plain = (1..=64).contains(&name.len())
                        && name.bytes().all(|b| {
                            b.is_ascii_alphanumeric()
                                || matches!(b, b'_' | b'.' | b'-' | b'[' | b']')
                        });
                    let header_ok = place == "query"
                        || name
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'));
                    if plain && header_ok {
                        let kind = if place == "query" { "query" } else { "header" };
                        rules.push(RuleText {
                            id: format!("{route}-{kind}-{}", slug(name, 32)),
                            kind,
                            name: if kind == "header" {
                                name.to_ascii_lowercase()
                            } else {
                                name.clone()
                            },
                        });
                        self.add(
                            code("parameter-required-checked"),
                            Some(label),
                            Some(&tame(&format!("{place}:{name}"), 80)),
                        );
                    } else {
                        self.add(
                            code("parameter-name-not-expressible"),
                            Some(label),
                            Some(&tame(name, 64)),
                        );
                    }
                }
                _ => {}
            }
        }
        // Two names can have one slug: the second gets a number.
        let mut seen = BTreeSet::new();
        for rule in &mut rules {
            let base = rule.id.clone();
            let mut n = 1;
            while !seen.insert(rule.id.clone()) {
                n += 1;
                rule.id = format!("{base}-{n}");
            }
        }
        if path_params > 0 {
            self.add(
                code("path-parameters-not-checked"),
                Some(label),
                Some(&path_params.to_string()),
            );
        }
        rules
    }

    /// The body block of an operation, when it has exactly one JSON body.
    fn body(&mut self, label: &str, operation: &'a Map<String, Value>, _max: u64) -> Option<Body> {
        let raw = operation.get("requestBody")?;
        let request = self.resolve(raw, label)?.as_object()?;
        let content = request.get("content")?.as_object()?;
        let media: Vec<&String> = content.keys().collect();
        let json_key = media.iter().find(|k| {
            k.split(';')
                .next()
                .is_some_and(|m| m.trim().eq_ignore_ascii_case("application/json"))
        });
        let (Some(json_key), 1) = (json_key, media.len()) else {
            let names: Vec<String> = media.iter().map(|k| tame(k, 40)).collect();
            self.add(
                code(if json_key.is_some() {
                    "body-not-checked"
                } else {
                    "content-type-not-checked"
                }),
                Some(label),
                Some(&names.join(",")),
            );
            return None;
        };
        if request.get("required").and_then(Value::as_bool) == Some(true) {
            self.add(code("required-body-not-enforced"), Some(label), None);
        }
        let schema = content
            .get(*json_key)
            .and_then(Value::as_object)
            .and_then(|m| m.get("schema"))
            .map(|schema| {
                self.nodes = 0;
                self.bytes = 0;
                self.stack.clear();
                self.convert(schema, 0, label, true)
            })
            .filter(|schema| schema.is_object())
            .filter(|schema| {
                // The files of all operations together stay below a budget.
                self.total += schema.to_string().len();
                if self.total > MAX_TOTAL_BYTES {
                    self.add(code("schema-too-large"), Some(label), Some("total"));
                    return false;
                }
                true
            });
        self.add(code("body-checked"), Some(label), None);
        Some(Body { schema })
    }

    /// Converts one OpenAPI schema into the subset of JSON Schema that the
    /// compiler reads. What cannot be said becomes `true` or is dropped, and
    /// the report says which.
    fn convert(&mut self, node: &'a Value, depth: usize, label: &str, top: bool) -> Value {
        self.nodes += 1;
        if self.bytes > MAX_OPERATION_BYTES {
            return Value::Bool(true);
        }
        if self.nodes > MAX_NODES {
            if self.nodes == MAX_NODES + 1 {
                self.add(code("schema-too-large"), Some(label), None);
            }
            return Value::Bool(true);
        }
        if depth > MAX_DEPTH {
            self.add(code("schema-too-deep"), Some(label), None);
            return Value::Bool(true);
        }
        let mut node = node;
        let mut entered = 0usize;
        // Follow `$ref`, and leave a cycle as it is found.
        while let Some(reference) = node.get("$ref").and_then(Value::as_str) {
            let Some(pointer) = reference.strip_prefix('#') else {
                self.add(code("ref-not-local"), Some(label), None);
                self.unwind(entered);
                return Value::Bool(true);
            };
            if self.stack.iter().any(|seen| seen == reference) || entered >= MAX_REF_DEPTH {
                self.add(
                    code("ref-recursive"),
                    Some(label),
                    Some(&tame(reference, 80)),
                );
                self.unwind(entered);
                return Value::Bool(true);
            }
            let doc = self.doc;
            let Some(found) = doc.pointer(pointer) else {
                self.add(
                    code("ref-not-found"),
                    Some(label),
                    Some(&tame(reference, 80)),
                );
                self.unwind(entered);
                return Value::Bool(true);
            };
            self.stack.push(reference.to_owned());
            entered += 1;
            node = found;
        }
        let out = self.convert_node(node, depth, label, top);
        self.unwind(entered);
        out
    }

    /// Counts bytes of text that the output takes over. True when the
    /// budget of the operation is used up: the caller leaves the schema open.
    fn charge(&mut self, bytes: usize, label: &str) -> bool {
        self.bytes = self.bytes.saturating_add(bytes);
        if self.bytes > MAX_OPERATION_BYTES {
            if self.bytes - bytes <= MAX_OPERATION_BYTES {
                self.add(code("schema-too-large"), Some(label), Some("bytes"));
            }
            return true;
        }
        false
    }

    fn unwind(&mut self, entered: usize) {
        let keep = self.stack.len().saturating_sub(entered);
        self.stack.truncate(keep);
    }

    fn convert_node(&mut self, node: &'a Value, depth: usize, label: &str, top: bool) -> Value {
        let object = match node {
            Value::Bool(true) => return Value::Bool(true),
            Value::Object(object) => object,
            _ => {
                self.add(
                    code("schema-became-any"),
                    Some(label),
                    Some("not an object"),
                );
                return Value::Bool(true);
            }
        };
        let note = |t: &mut Self, word: &'static str, key: &str| {
            t.add(code(word), Some(label), Some(&tame(key, 48)));
        };
        // Things that cannot be said in the subset, and that change what is
        // valid so much that the whole node is left open.
        if object.get("nullable").and_then(Value::as_bool) == Some(true) {
            note(self, "schema-became-any", "nullable");
            return Value::Bool(true);
        }
        let mut kind = match object.get("type") {
            Some(Value::String(kind)) => Some(kind.as_str()),
            Some(_) => {
                note(self, "schema-became-any", "type-list");
                return Value::Bool(true);
            }
            None => None,
        };
        for key in [
            "allOf",
            "oneOf",
            "anyOf",
            "not",
            "if",
            "then",
            "else",
            "const",
            "prefixItems",
            "patternProperties",
            "propertyNames",
            "unevaluatedProperties",
            "dependentSchemas",
            "dependentRequired",
            "contains",
            "discriminator",
        ] {
            if object.contains_key(key) {
                note(self, "schema-keyword-not-supported", key);
            }
        }
        if kind.is_none() {
            let inferred = if object.contains_key("properties")
                || object.contains_key("required")
                || object.contains_key("additionalProperties")
            {
                Some("object")
            } else if object.contains_key("items") || object.contains_key("maxItems") {
                Some("array")
            } else {
                None
            };
            if let Some(inferred) = inferred {
                note(self, "type-inferred", inferred);
                kind = Some(inferred);
            } else {
                let loose = object.keys().any(|k| {
                    !ANNOTATIONS.contains(&k.as_str())
                        && !k.starts_with("x-")
                        && !k.starts_with('$')
                        && !k.is_empty()
                });
                if loose {
                    note(self, "schema-became-any", "type-missing");
                }
                return Value::Bool(true);
            }
        }
        let Some(kind) = kind else {
            return Value::Bool(true);
        };
        let allowed: &[&str] = match kind {
            "null" | "boolean" => &[],
            "number" | "integer" => &["minimum", "maximum"],
            "string" => &["minLength", "maxLength", "pattern", "enum"],
            "array" => &["items", "maxItems"],
            "object" => &["properties", "required", "additionalProperties"],
            other => {
                note(self, "schema-became-any", other);
                return Value::Bool(true);
            }
        };
        let mut out = Map::new();
        out.insert("type".into(), Value::String(kind.to_owned()));
        for (key, value) in object {
            let key = key.as_str();
            if key == "type"
                || ANNOTATIONS.contains(&key)
                || key.starts_with("x-")
                || key.starts_with('$')
                || key == "nullable"
                || [
                    "allOf",
                    "oneOf",
                    "anyOf",
                    "not",
                    "if",
                    "then",
                    "else",
                    "const",
                    "prefixItems",
                    "patternProperties",
                    "propertyNames",
                    "unevaluatedProperties",
                    "dependentSchemas",
                    "dependentRequired",
                    "contains",
                    "discriminator",
                ]
                .contains(&key)
            {
                continue;
            }
            if !allowed.contains(&key) {
                note(self, "schema-keyword-dropped", key);
                continue;
            }
            match key {
                "minimum" | "maximum" => {
                    if value.is_number() {
                        out.insert(key.into(), value.clone());
                    } else {
                        note(self, "schema-keyword-dropped", key);
                    }
                }
                "minLength" | "maxLength" | "maxItems" => {
                    match value.as_u64().filter(|n| *n <= u64::from(u32::MAX)) {
                        Some(n) => {
                            out.insert(key.into(), json!(n));
                        }
                        None => note(self, "schema-keyword-dropped", key),
                    }
                }
                "pattern" => match value.as_str().filter(|p| p.len() <= 1024) {
                    Some(pattern) => {
                        if self.charge(pattern.len(), label) {
                            return Value::Bool(true);
                        }
                        out.insert(key.into(), json!(pattern));
                    }
                    None => note(self, "schema-keyword-dropped", key),
                },
                "enum" => match value.as_array() {
                    Some(items)
                        if !items.is_empty()
                            && items.len() <= 1024
                            && items.iter().all(Value::is_string) =>
                    {
                        let size = items.iter().filter_map(Value::as_str).map(str::len).sum();
                        if self.charge(size, label) {
                            return Value::Bool(true);
                        }
                        out.insert(key.into(), value.clone());
                    }
                    _ => note(self, "schema-keyword-dropped", "enum-not-strings"),
                },
                "items" => {
                    if value.is_object() || value.is_boolean() {
                        let child = self.convert(value, depth + 1, label, false);
                        out.insert(key.into(), child);
                    } else {
                        note(self, "schema-keyword-dropped", key);
                    }
                }
                "properties" => {
                    let mut properties = Map::new();
                    if let Some(map) = value.as_object() {
                        for (name, schema) in map.iter().take(1024) {
                            if self.charge(name.len(), label) {
                                return Value::Bool(true);
                            }
                            let child = self.convert(schema, depth + 1, label, false);
                            properties.insert(name.clone(), child);
                        }
                    }
                    out.insert(key.into(), Value::Object(properties));
                }
                "required" => match value.as_array() {
                    Some(items) if items.iter().all(Value::is_string) && items.len() <= 1024 => {
                        let size = items.iter().filter_map(Value::as_str).map(str::len).sum();
                        if self.charge(size, label) {
                            return Value::Bool(true);
                        }
                        out.insert(key.into(), value.clone());
                    }
                    _ => note(self, "schema-keyword-dropped", key),
                },
                _ => match value {
                    Value::Bool(allowed) => {
                        out.insert(key.into(), Value::Bool(*allowed));
                    }
                    _ => note(
                        self,
                        "schema-keyword-dropped",
                        "additionalProperties-schema",
                    ),
                },
            }
        }
        let _ = top;
        Value::Object(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn options() -> Options {
        Options {
            upstream: "app".into(),
            max_body_bytes: 65536,
        }
    }

    fn codes(output: &Output) -> Vec<&'static str> {
        output.report.entries.iter().map(|e| e.code).collect()
    }

    /// One enum of about 200 KB that many properties reference.
    fn heavy(properties: usize) -> Vec<u8> {
        let values: Vec<String> = (0..1000).map(|n| format!("{n:0>200}")).collect();
        let props: Map<String, Value> = (0..properties)
            .map(|n| (format!("p{n}"), json!({"$ref": "#/components/schemas/Big"})))
            .collect();
        serde_json::to_vec(&json!({
            "openapi": "3.0.3",
            "paths": {"/a": {"post": {"requestBody": {"content": {"application/json": {
                "schema": {"type": "object", "properties": props}}}}}}},
            "components": {"schemas": {"Big": {"type": "string", "enum": values}}}
        }))
        .unwrap()
    }

    #[test]
    fn a_large_enum_referenced_many_times_stays_within_the_budget() {
        let output = translate(&heavy(400), &options()).unwrap();
        let written: usize = output.schemas.iter().map(|(_, bytes)| bytes.len()).sum();
        assert!(written <= MAX_OPERATION_BYTES, "{written}");
        assert!(codes(&output).contains(&"schema-too-large"));
        // A document that stays below the budget keeps its schema.
        let small = translate(&heavy(1), &options()).unwrap();
        assert_eq!(small.schemas.len(), 1);
        assert!(!codes(&small).contains(&"schema-too-large"));
    }

    #[test]
    fn schemas_of_all_operations_together_are_bounded() {
        let values: Vec<String> = (0..1000).map(|n| format!("{n:0>200}")).collect();
        let mut paths = Map::new();
        for n in 0..60 {
            paths.insert(
                format!("/p{n}"),
                json!({"post": {"requestBody": {"content": {"application/json": {
                "schema": {"type": "object", "properties": {
                    "a": {"$ref": "#/components/schemas/Big"}
                }}}}}}}),
            );
        }
        let doc = json!({"openapi": "3.1.0", "paths": paths,
            "components": {"schemas": {"Big": {"type": "string", "enum": values}}}});
        let output = translate(&serde_json::to_vec(&doc).unwrap(), &options()).unwrap();
        let written: usize = output.schemas.iter().map(|(_, bytes)| bytes.len()).sum();
        // The pretty form is a little larger than the compact form that is counted.
        assert!(written < MAX_TOTAL_BYTES + (1 << 20), "{written}");
        assert!(!output.schemas.is_empty() && output.schemas.len() < 60);
        assert!(codes(&output).contains(&"schema-too-large"));
    }

    #[test]
    fn a_path_item_that_is_only_a_reference_is_reported() {
        let doc = json!({"openapi": "3.0.3", "paths": {
            "/a": {"$ref": "#/components/pathItems/A"},
            "/b": "nope",
            "/c": {"get": {}}
        }});
        let output = translate(&serde_json::to_vec(&doc).unwrap(), &options()).unwrap();
        let refs = codes(&output)
            .into_iter()
            .filter(|c| *c == "path-item-ref-not-followed")
            .count();
        assert_eq!(refs, 2);
        assert_eq!(output.report.summary.routes, 1);
    }
}
