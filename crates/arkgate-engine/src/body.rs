//! Bounded JSON and URL-encoded form body parsing, JSON Pointer lookup, and schema validation.

use std::fmt;

use serde::de::{DeserializeSeed, Deserializer, Error as DeError, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};

use crate::error::EngineError;
use crate::ir::{BodyPolicy, Schema};
use crate::matcher::Matcher;

const JSON: &str = "application/json";

/// A body parsed within the limits of a [`BodyPolicy`].
#[derive(Debug, Clone, PartialEq)]
pub struct ParsedBody {
    value: Value,
}

/// Why a body could not be used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BodyError {
    /// The declared media type does not match the route.
    ContentTypeMismatch,
    /// The body is not valid for its media type, has a duplicate object key,
    /// or exceeds the depth limit.
    Unparseable,
}

/// Parses a buffered body according to the route policy.
///
/// The outer error is an engine failure. The inner error is a property of
/// the request and is handled by the route policy.
///
/// An object with a duplicate key is rejected, because parsers disagree on
/// which value wins and an upstream could read a different one.
pub fn parse(
    policy: &BodyPolicy,
    content_type: &str,
    data: &[u8],
) -> Result<Result<ParsedBody, BodyError>, EngineError> {
    let media_type = content_type.split(';').next().unwrap_or("").trim();
    if !media_type.eq_ignore_ascii_case(&policy.content_type) {
        return Ok(Err(BodyError::ContentTypeMismatch));
    }
    let budget = policy.max_keys.unwrap_or(1024);
    if data.len() as u64 > policy.max_bytes {
        return Ok(Err(BodyError::Unparseable));
    }
    if media_type.eq_ignore_ascii_case("application/x-www-form-urlencoded") {
        let Ok(text) = std::str::from_utf8(data) else {
            return Ok(Err(BodyError::Unparseable));
        };
        let mut fields = Map::new();
        for pair in text.split('&').filter(|v| !v.is_empty()) {
            if fields.len() >= budget as usize || policy.max_depth == 0 {
                return Ok(Err(BodyError::Unparseable));
            }
            let Ok(parts) = crate::normalize::query(pair) else {
                return Ok(Err(BodyError::Unparseable));
            };
            for (key, value) in parts {
                if key.is_empty() || fields.insert(key, Value::String(value)).is_some() {
                    return Ok(Err(BodyError::Unparseable));
                }
            }
        }
        return Ok(Ok(ParsedBody {
            value: Value::Object(fields),
        }));
    }
    if !media_type.eq_ignore_ascii_case(JSON) {
        return Err(EngineError::NotImplemented(
            "body::parse for non-JSON bodies",
        ));
    }

    // serde_json stops at a fixed recursion depth, so deep input cannot
    // overflow the stack before the policy limit is checked below.
    let mut deserializer = serde_json::Deserializer::from_slice(data);
    let value = match StrictValue(&std::cell::Cell::new(budget)).deserialize(&mut deserializer) {
        Ok(value) => value,
        Err(_) => return Ok(Err(BodyError::Unparseable)),
    };
    if deserializer.end().is_err() {
        return Ok(Err(BodyError::Unparseable));
    }
    if depth(&value) > usize::from(policy.max_depth) {
        return Ok(Err(BodyError::Unparseable));
    }
    Ok(Ok(ParsedBody { value }))
}

impl ParsedBody {
    /// The whole parsed value.
    pub fn root(&self) -> &Value {
        &self.value
    }

    /// Looks up a value by RFC 6901 JSON Pointer.
    pub fn pointer(&self, pointer: &str) -> Option<&Value> {
        self.value.pointer(pointer)
    }

    /// Returns true when any of `keys` appears as an object key at any depth.
    pub fn has_key_anywhere(&self, keys: &[String]) -> bool {
        let mut stack = vec![&self.value];
        while let Some(value) = stack.pop() {
            match value {
                Value::Object(map) => {
                    if keys.iter().any(|key| map.contains_key(key)) {
                        return true;
                    }
                    stack.extend(map.values());
                }
                Value::Array(items) => stack.extend(items),
                _ => {}
            }
        }
        false
    }

    /// Validates the body against a schema. Returns the pointer of the first violation.
    pub fn validate(&self, schema: &CompiledSchema) -> Result<(), String> {
        let mut pointer = String::new();
        schema.check(&self.value, &mut pointer)
    }
}

/// A [`Schema`] prepared for repeated validation, with its patterns compiled once.
#[derive(Debug, Clone)]
pub struct CompiledSchema {
    node: Node,
}

#[derive(Debug, Clone)]
enum Node {
    Any,
    Null,
    Boolean,
    Number {
        minimum: Option<f64>,
        maximum: Option<f64>,
        integer: bool,
    },
    String {
        min_length: Option<u32>,
        max_length: Option<u32>,
        pattern: Option<Matcher>,
        one_of: Vec<String>,
    },
    Array {
        items: Box<Node>,
        max_items: Option<u32>,
    },
    Object {
        properties: Vec<(String, Node)>,
        required: Vec<String>,
        additional_properties: bool,
    },
}

impl CompiledSchema {
    /// Prepares a schema. Fails when a pattern is invalid or too large.
    pub fn new(schema: &Schema) -> Result<Self, EngineError> {
        Ok(Self {
            node: Node::build(schema)?,
        })
    }

    fn check(&self, value: &Value, pointer: &mut String) -> Result<(), String> {
        self.node.check(value, pointer)
    }
}

impl Node {
    fn build(schema: &Schema) -> Result<Self, EngineError> {
        Ok(match schema {
            Schema::Any => Node::Any,
            Schema::Null => Node::Null,
            Schema::Boolean => Node::Boolean,
            Schema::Number {
                minimum,
                maximum,
                integer,
            } => Node::Number {
                minimum: *minimum,
                maximum: *maximum,
                integer: *integer,
            },
            Schema::String {
                min_length,
                max_length,
                pattern,
                one_of,
            } => Node::String {
                min_length: *min_length,
                max_length: *max_length,
                pattern: match pattern {
                    Some(pattern) => {
                        Some(Matcher::new(&crate::ir::StrMatch::Regex(pattern.clone()))?)
                    }
                    None => None,
                },
                one_of: one_of.clone(),
            },
            Schema::Array { items, max_items } => Node::Array {
                items: Box::new(Node::build(items)?),
                max_items: *max_items,
            },
            Schema::Object {
                properties,
                required,
                additional_properties,
            } => Node::Object {
                properties: properties
                    .iter()
                    .map(|(name, schema)| Ok((name.clone(), Node::build(schema)?)))
                    .collect::<Result<_, EngineError>>()?,
                required: required.clone(),
                additional_properties: *additional_properties,
            },
        })
    }

    fn check(&self, value: &Value, pointer: &mut String) -> Result<(), String> {
        let ok = match (self, value) {
            (Node::Any, _) => true,
            (Node::Null, Value::Null) => true,
            (Node::Boolean, Value::Bool(_)) => true,
            (
                Node::Number {
                    minimum,
                    maximum,
                    integer,
                },
                Value::Number(number),
            ) => number_ok(number, *minimum, *maximum, *integer),
            (
                Node::String {
                    min_length,
                    max_length,
                    pattern,
                    one_of,
                },
                Value::String(text),
            ) => {
                let length = text.chars().count();
                min_length.is_none_or(|min| length >= min as usize)
                    && max_length.is_none_or(|max| length <= max as usize)
                    && pattern.as_ref().is_none_or(|p| p.is_match(text))
                    && (one_of.is_empty() || one_of.iter().any(|allowed| allowed == text))
            }
            (Node::Array { items, max_items }, Value::Array(values)) => {
                if max_items.is_some_and(|max| values.len() > max as usize) {
                    false
                } else {
                    for (index, item) in values.iter().enumerate() {
                        let saved = pointer.len();
                        pointer.push('/');
                        pointer.push_str(&index.to_string());
                        items.check(item, pointer)?;
                        pointer.truncate(saved);
                    }
                    true
                }
            }
            (
                Node::Object {
                    properties,
                    required,
                    additional_properties,
                },
                Value::Object(map),
            ) => {
                if let Some(missing) = required.iter().find(|name| !map.contains_key(*name)) {
                    push_token(pointer, missing);
                    return Err(pointer.clone());
                }
                for (name, child) in map {
                    let saved = pointer.len();
                    push_token(pointer, name);
                    match properties.iter().find(|(known, _)| known == name) {
                        Some((_, schema)) => schema.check(child, pointer)?,
                        None if *additional_properties => {}
                        None => return Err(pointer.clone()),
                    }
                    pointer.truncate(saved);
                }
                true
            }
            _ => false,
        };
        if ok { Ok(()) } else { Err(pointer.clone()) }
    }
}

fn number_ok(number: &Number, minimum: Option<f64>, maximum: Option<f64>, integer: bool) -> bool {
    let Some(value) = number.as_f64() else {
        return false;
    };
    let is_integer = number.is_i64() || number.is_u64() || value.fract() == 0.0;
    (!integer || is_integer)
        && minimum.is_none_or(|min| value >= min)
        && maximum.is_none_or(|max| value <= max)
}

/// Appends one reference token to a JSON Pointer, escaped as RFC 6901 requires.
fn push_token(pointer: &mut String, token: &str) {
    pointer.push('/');
    for c in token.chars() {
        match c {
            '~' => pointer.push_str("~0"),
            '/' => pointer.push_str("~1"),
            other => pointer.push(other),
        }
    }
}

/// Nesting depth: 0 for a scalar, 1 for a flat array or object.
fn depth(root: &Value) -> usize {
    let mut deepest = 0;
    let mut stack = vec![(root, 0usize)];
    while let Some((value, level)) = stack.pop() {
        match value {
            Value::Object(map) => {
                deepest = deepest.max(level + 1);
                stack.extend(map.values().map(|child| (child, level + 1)));
            }
            Value::Array(items) => {
                deepest = deepest.max(level + 1);
                stack.extend(items.iter().map(|child| (child, level + 1)));
            }
            _ => {}
        }
    }
    deepest
}

/// Deserializes a JSON value and fails on a duplicate object key.
#[derive(Clone, Copy)]
struct StrictValue<'a>(&'a std::cell::Cell<u32>);

impl<'de> DeserializeSeed<'de> for StrictValue<'_> {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for StrictValue<'_> {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON value")
    }

    fn visit_bool<E>(self, value: bool) -> Result<Value, E> {
        Ok(Value::Bool(value))
    }

    fn visit_i64<E>(self, value: i64) -> Result<Value, E> {
        Ok(Value::Number(value.into()))
    }

    fn visit_u64<E>(self, value: u64) -> Result<Value, E> {
        Ok(Value::Number(value.into()))
    }

    fn visit_f64<E: DeError>(self, value: f64) -> Result<Value, E> {
        Number::from_f64(value)
            .map(Value::Number)
            .ok_or_else(|| E::custom("number is not finite"))
    }

    fn visit_str<E>(self, value: &str) -> Result<Value, E> {
        Ok(Value::String(value.to_owned()))
    }

    fn visit_string<E>(self, value: String) -> Result<Value, E> {
        Ok(Value::String(value))
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut items = Vec::new();
        while let Some(item) = seq.next_element_seed(self)? {
            items.push(item);
        }
        Ok(Value::Array(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut access: A) -> Result<Value, A::Error> {
        let mut map = Map::new();
        while let Some(key) = access.next_key::<String>()? {
            self.0.set(
                self.0
                    .get()
                    .checked_sub(1)
                    .ok_or_else(|| A::Error::custom("key limit"))?,
            );
            let value = access.next_value_seed(self)?;
            if map.insert(key, value).is_some() {
                return Err(A::Error::custom("duplicate object key"));
            }
        }
        Ok(Value::Object(map))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::{BodyFailure, Pattern};

    fn policy(max_depth: u16) -> BodyPolicy {
        BodyPolicy {
            content_type: JSON.into(),
            max_bytes: 65536,
            max_depth,
            max_keys: None,
            max_inspect_ms: 5,
            on_oversize: BodyFailure::Block { status: 413 },
            on_unparseable: BodyFailure::Block { status: 400 },
            schema: None,
        }
    }

    fn body(text: &str) -> ParsedBody {
        parse(&policy(16), JSON, text.as_bytes()).unwrap().unwrap()
    }

    fn compiled(schema: Schema) -> CompiledSchema {
        CompiledSchema::new(&schema).unwrap()
    }

    fn string(
        min: Option<u32>,
        max: Option<u32>,
        pattern: Option<&str>,
        one_of: &[&str],
    ) -> Schema {
        Schema::String {
            min_length: min,
            max_length: max,
            pattern: pattern.map(|source| Pattern {
                source: source.into(),
            }),
            one_of: one_of.iter().map(|s| s.to_string()).collect(),
        }
    }

    #[test]
    fn content_type_must_match_the_policy() {
        let p = policy(8);
        assert_eq!(
            parse(&p, "text/plain", b"{}").unwrap(),
            Err(BodyError::ContentTypeMismatch)
        );
        assert_eq!(
            parse(&p, "", b"{}").unwrap(),
            Err(BodyError::ContentTypeMismatch)
        );
        assert!(
            parse(&p, "Application/JSON; charset=utf-8", b"{}")
                .unwrap()
                .is_ok()
        );
    }

    #[test]
    fn form_fields_use_strict_decoding_and_bounded_keys() {
        let mut p = policy(8);
        p.content_type = "application/x-www-form-urlencoded".into();
        p.max_keys = Some(2);
        let parse_form = |s: &str| parse(&p, &p.content_type, s.as_bytes()).unwrap();
        let form = parse_form("name=one+two&tag=%2B").unwrap();
        assert_eq!(
            form.pointer("/name"),
            Some(&Value::String("one two".into()))
        );
        assert_eq!(form.pointer("/tag"), Some(&Value::String("+".into())));
        for bad in ["=x", "a=1&%61=2", "a=%zz", "a=%FF", "a=b&b=c&c=d"] {
            assert_eq!(parse_form(bad), Err(BodyError::Unparseable));
        }
    }

    #[test]
    fn json_key_limit_counts_objects_inside_arrays() {
        let mut p = policy(8);
        p.max_keys = Some(2);
        assert!(parse(&p, JSON, br#"{"a":[{"b":1}]}"#).unwrap().is_ok());
        assert_eq!(
            parse(&p, JSON, br#"{"a":[{"b":1},{"c":2}]}"#).unwrap(),
            Err(BodyError::Unparseable)
        );
    }

    #[test]
    fn invalid_json_is_unparseable() {
        for text in [
            "",
            "{",
            "{\"a\":}",
            "[1,]",
            "{} {}",
            "{}x",
            "nul",
            "'a'",
            "\u{feff}{}",
        ] {
            assert_eq!(
                parse(&policy(8), JSON, text.as_bytes()).unwrap(),
                Err(BodyError::Unparseable),
                "{text:?}"
            );
        }
    }

    #[test]
    fn duplicate_keys_are_unparseable() {
        for text in [
            r#"{"a":1,"a":2}"#,
            r#"{"x":{"a":1,"a":1}}"#,
            r#"[{"k":1,"k":2}]"#,
        ] {
            assert_eq!(
                parse(&policy(8), JSON, text.as_bytes()).unwrap(),
                Err(BodyError::Unparseable),
                "{text}"
            );
        }
    }

    #[test]
    fn depth_limit_is_enforced() {
        assert!(parse(&policy(0), JSON, b"1").unwrap().is_ok());
        assert_eq!(
            parse(&policy(0), JSON, b"[]").unwrap(),
            Err(BodyError::Unparseable)
        );
        assert!(parse(&policy(2), JSON, br#"{"a":[1]}"#).unwrap().is_ok());
        assert_eq!(
            parse(&policy(2), JSON, br#"{"a":[[1]]}"#).unwrap(),
            Err(BodyError::Unparseable)
        );
    }

    #[test]
    fn very_deep_input_does_not_overflow_the_stack() {
        let text = format!("{}{}", "[".repeat(100_000), "]".repeat(100_000));
        assert_eq!(
            parse(&policy(u16::MAX), JSON, text.as_bytes()).unwrap(),
            Err(BodyError::Unparseable)
        );
    }

    #[test]
    fn pointer_follows_rfc_6901() {
        let b = body(r#"{"query":{"type":"match"},"list":[10,20],"a/b":1,"m~n":2,"":3}"#);
        assert_eq!(b.pointer("/query/type"), Some(&Value::from("match")));
        assert_eq!(b.pointer("/list/1"), Some(&Value::from(20)));
        assert_eq!(b.pointer("/a~1b"), Some(&Value::from(1)));
        assert_eq!(b.pointer("/m~0n"), Some(&Value::from(2)));
        assert_eq!(b.pointer("/"), Some(&Value::from(3)));
        assert!(b.pointer("").is_some());
        assert_eq!(b.pointer("/missing"), None);
        assert_eq!(b.pointer("/list/9"), None);
        assert_eq!(b.pointer("query"), None);
    }

    #[test]
    fn key_search_reaches_nested_objects_and_arrays() {
        let b = body(r#"{"query":{"bool":{"must":[{"term":{"a":1}},{"script":{"source":"x"}}]}}}"#);
        assert!(b.has_key_anywhere(&["script".into()]));
        assert!(b.has_key_anywhere(&["nope".into(), "term".into()]));
        assert!(!b.has_key_anywhere(&["runtime_mappings".into()]));
        assert!(!b.has_key_anywhere(&[]));
        assert!(!body(r#"["script"]"#).has_key_anywhere(&["script".into()]));
    }

    #[test]
    fn schema_scalars() {
        assert!(body("null").validate(&compiled(Schema::Null)).is_ok());
        assert!(body("true").validate(&compiled(Schema::Boolean)).is_ok());
        assert!(body("1").validate(&compiled(Schema::Any)).is_ok());
        assert_eq!(
            body("1").validate(&compiled(Schema::Null)),
            Err(String::new())
        );
        assert_eq!(
            body("\"x\"").validate(&compiled(Schema::Boolean)),
            Err(String::new())
        );
    }

    #[test]
    fn schema_numbers() {
        let schema = compiled(Schema::Number {
            minimum: Some(0.0),
            maximum: Some(100.0),
            integer: true,
        });
        for ok in ["0", "100", "42", "42.0"] {
            assert!(body(ok).validate(&schema).is_ok(), "{ok}");
        }
        for bad in ["-1", "101", "1.5", "\"1\"", "null"] {
            assert!(body(bad).validate(&schema).is_err(), "{bad}");
        }
    }

    #[test]
    fn schema_strings() {
        let schema = compiled(string(Some(2), Some(4), Some("^[a-z]+$"), &[]));
        assert!(body("\"abc\"").validate(&schema).is_ok());
        for bad in ["\"a\"", "\"abcde\"", "\"AB\"", "1"] {
            assert!(body(bad).validate(&schema).is_err(), "{bad}");
        }
        let counted_in_chars = compiled(string(None, Some(2), None, &[]));
        assert!(body("\"\u{e9}\u{e9}\"").validate(&counted_in_chars).is_ok());

        let allowed = compiled(string(None, None, None, &["match", "term"]));
        assert!(body("\"term\"").validate(&allowed).is_ok());
        assert!(body("\"script\"").validate(&allowed).is_err());
    }

    #[test]
    fn schema_arrays_report_the_failing_index() {
        let schema = compiled(Schema::Array {
            items: Box::new(Schema::Boolean),
            max_items: Some(3),
        });
        assert!(body("[true,false]").validate(&schema).is_ok());
        assert_eq!(body("[true,1]").validate(&schema), Err("/1".into()));
        assert_eq!(
            body("[true,true,true,true]").validate(&schema),
            Err(String::new())
        );
    }

    #[test]
    fn schema_objects() {
        let schema = compiled(Schema::Object {
            properties: vec![
                ("query".into(), string(None, Some(8), None, &[])),
                (
                    "size".into(),
                    Schema::Number {
                        minimum: Some(1.0),
                        maximum: Some(100.0),
                        integer: true,
                    },
                ),
            ],
            required: vec!["query".into()],
            additional_properties: false,
        });
        assert!(
            body(r#"{"query":"abc","size":10}"#)
                .validate(&schema)
                .is_ok()
        );
        assert!(body(r#"{"query":"abc"}"#).validate(&schema).is_ok());
        assert_eq!(
            body(r#"{"size":10}"#).validate(&schema),
            Err("/query".into())
        );
        assert_eq!(
            body(r#"{"query":"abc","size":1000}"#).validate(&schema),
            Err("/size".into())
        );
        assert_eq!(
            body(r#"{"query":"abc","a/b":1}"#).validate(&schema),
            Err("/a~1b".into())
        );
        assert_eq!(body("[]").validate(&schema), Err(String::new()));
    }

    #[test]
    fn schema_allows_extra_properties_when_configured() {
        let schema = compiled(Schema::Object {
            properties: Vec::new(),
            required: Vec::new(),
            additional_properties: true,
        });
        assert!(body(r#"{"anything":[1,2,3]}"#).validate(&schema).is_ok());
    }

    #[test]
    fn schema_with_invalid_pattern_fails_to_compile() {
        assert!(matches!(
            CompiledSchema::new(&string(None, None, Some("(unclosed"), &[])),
            Err(EngineError::InvalidPattern { .. })
        ));
    }
}
