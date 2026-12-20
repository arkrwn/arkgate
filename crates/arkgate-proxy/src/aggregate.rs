//! The answer of an aggregate route of ADR 0049: what one backend answer
//! must be, and how the answers become one JSON object.
//!
//! Pure: bytes in, bytes out. It never touches Pingora, the filesystem or
//! the network, and it builds no JSON tree: a checked answer stays the text
//! that came, so the memory is the body and not a multiple of it.

use arkgate_engine::ir::{AggregateFailure, AggregateRoute};
use std::collections::BTreeMap;

/// The member that only the proxy writes. A backend key may not start with
/// it, so no backend answer can shadow it. It is written first, before
/// every key of a backend, so that a reader finds it without reading on.
pub const RESERVED: &str = "_arkgate";

/// The most levels of the combined body, the object that the proxy writes
/// counted as the first. A client that reads the answer with a limit of 32
/// can read every answer that this module gives.
pub const MAX_DEPTH: usize = 32;

/// The deepest value of one backend answer, its outermost value at 0. That
/// value is the second level of the combined body, so 30 here is level 32
/// there. The limit of a transformation is its own and two higher: an
/// answer that it takes whole would be too deep under a key.
const BACKEND_DEPTH: usize = MAX_DEPTH - 2;

/// Checks one backend answer in one pass and gives its text back.
/// The kibibytes that one fan out of a route reserves: every backend body
/// at its limit and the combined body at its own.
pub fn reserve(route: &AggregateRoute) -> u32 {
    let bytes = route.backends.len() as u64 * route.max_bytes + route.max_total_bytes;
    u32::try_from(bytes.div_ceil(1024)).unwrap_or(u32::MAX)
}

pub fn value(body: &[u8], max_bytes: u64) -> Result<&[u8], &'static str> {
    // The scan of a transformation, told that this body is passed on as
    // text: UTF-8, the grammar, duplicate keys, trailing bytes and the
    // size. It walks the bytes once, keeps no tree and copies no string
    // that is only a value. A number needs its grammar and a size that a
    // double holds, not the exact reading that a transformation asks for,
    // since its text is what the client gets. The depth is lower by the
    // level that the combined object adds.
    let checked = crate::transform::check_text(body, max_bytes, BACKEND_DEPTH);
    checked.map_err(|refused| match refused {
        crate::transform::Refused::TooLarge => "size",
        crate::transform::Refused::Parse => "parse",
        crate::transform::Refused::Number => "number",
        crate::transform::Refused::DuplicateKey => "duplicate-key",
        crate::transform::Refused::Depth => "depth",
        crate::transform::Refused::Pointer => "pointer",
    })?;
    Ok(body)
}

/// What the client gets from the backend answers, in the order of the block.
#[derive(Debug)]
pub enum Answer {
    Complete(Vec<u8>),
    Partial(Vec<u8>),
    /// Nothing to send: a backend failed under `on-failure "all"`, or all did.
    Failed,
}

/// Combines the answers, one per backend and in the order of the block.
/// `Err` is a refusal that no failure mode passes on.
pub fn answer(
    route: &AggregateRoute,
    answers: Vec<Option<Vec<u8>>>,
) -> Result<Answer, &'static str> {
    let mut members: BTreeMap<&str, &[u8]> = BTreeMap::new();
    let mut failed = Vec::new();
    for (backend, answer) in route.backends.iter().zip(&answers) {
        match answer {
            Some(text) => {
                members.insert(backend.key.as_str(), text.as_slice());
            }
            None => failed.push(backend.key.as_str()),
        }
    }
    let partial = !failed.is_empty();
    if partial && (route.on_failure == AggregateFailure::All || members.is_empty()) {
        return Ok(Answer::Failed);
    }
    let mut body = Vec::new();
    body.push(b'{');
    if partial {
        // Not a member of the map: the order of the bytes would put a key
        // that starts with an upper case letter or a digit before it.
        failed.sort();
        serde_json::to_writer(&mut body, RESERVED).map_err(|_| "parse")?;
        body.push(b':');
        serde_json::to_writer(&mut body, &serde_json::json!({ "partial": failed }))
            .map_err(|_| "parse")?;
    }
    // The text of a backend goes in as it came: a number keeps its spelling
    // and nothing is parsed twice.
    for (key, text) in &members {
        if body.len() > 1 {
            body.push(b',');
        }
        serde_json::to_writer(&mut body, key).map_err(|_| "parse")?;
        body.push(b':');
        body.extend_from_slice(text);
    }
    body.push(b'}');
    if body.len() as u64 > route.max_total_bytes {
        return Err("size");
    }
    Ok(if partial {
        Answer::Partial(body)
    } else {
        Answer::Complete(body)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkgate_engine::ir::AggregateBackend;

    fn route(on_failure: AggregateFailure) -> AggregateRoute {
        AggregateRoute {
            timeout_ms: 2000,
            backend_timeout_ms: 1000,
            max_bytes: 1024,
            max_total_bytes: 1024,
            on_failure,
            backends: vec![
                AggregateBackend {
                    upstream: "a".into(),
                    path: "/a".into(),
                    key: "a".into(),
                    forward_headers: Vec::new(),
                },
                AggregateBackend {
                    upstream: "b".into(),
                    path: "/b".into(),
                    key: "b".into(),
                    forward_headers: Vec::new(),
                },
            ],
        }
    }

    fn some(text: &str) -> Option<Vec<u8>> {
        Some(text.as_bytes().to_vec())
    }

    #[test]
    fn a_value_is_read_only_as_a_whole_checked_json() {
        assert_eq!(value(br#"{"a":1}"#, 1024), Ok(br#"{"a":1}"#.as_slice()));
        // The text is kept as it came, so a number keeps its spelling.
        assert_eq!(value(br#"{"a":1e2}"#, 1024), Ok(br#"{"a":1e2}"#.as_slice()));
        assert_eq!(value(br#"{"a":1"#, 1024).unwrap_err(), "parse");
        assert_eq!(value(br#"[]"#, 1024), Ok(b"[]".as_slice()));
        assert_eq!(
            value(br#"{"a":1,"a":2}"#, 1024).unwrap_err(),
            "duplicate-key"
        );
        let deep = "[".repeat(40) + &"]".repeat(40);
        assert_eq!(value(deep.as_bytes(), 1024).unwrap_err(), "depth");
        // A number is text here. One that a transformation refuses,
        // because a double does not hold it exactly, is taken as it is.
        for kept in [
            "0.1000000000000000055511151231257827",
            "12345678901234567890123",
            "1e-400",
        ] {
            let body = format!(r#"{{"a":{kept}}}"#);
            assert_eq!(value(body.as_bytes(), 1024), Ok(body.as_bytes()), "{kept}");
            assert!(crate::transform::check(body.as_bytes(), 1024).is_err());
        }
        // One that no double holds at all is refused: a common parser
        // refuses the whole body for it. At the edge and one above it.
        let most = "1.7976931348623157e308";
        assert_eq!(value(most.as_bytes(), 1024), Ok(most.as_bytes()));
        let digits = format!("1{}", "0".repeat(308));
        assert_eq!(value(digits.as_bytes(), 1024), Ok(digits.as_bytes()));
        for refused in [
            "1.7976931348623159e308".to_owned(),
            "1e309".to_owned(),
            "1e400".to_owned(),
            "0.001e312".to_owned(),
            "1e99999999999999999999999999".to_owned(),
            format!("1{}", "0".repeat(309)),
        ] {
            assert_eq!(
                value(refused.as_bytes(), 1024).unwrap_err(),
                "number",
                "{refused}"
            );
        }
        assert!(value(b"0e99999999999999999999999999", 1024).is_ok());
        assert!(value(b"0.0001e311", 1024).is_ok());
        assert_eq!(value(br#"{"a":1}"#, 4).unwrap_err(), "size");
    }

    /// The levels of a JSON text, counted without the code under test: one
    /// for each open bracket around a value, and one for a value that is
    /// not a container.
    fn levels(text: &str) -> usize {
        let (mut open, mut deepest, mut in_string, mut escaped) = (0usize, 0usize, false, false);
        let mut previous = b' ';
        for byte in text.bytes() {
            if in_string {
                match byte {
                    _ if escaped => escaped = false,
                    b'\\' => escaped = true,
                    b'"' => in_string = false,
                    _ => {}
                }
                continue;
            }
            match byte {
                b'[' | b'{' => {
                    open += 1;
                    deepest = deepest.max(open);
                }
                b']' | b'}' => open -= 1,
                b'"' => {
                    in_string = true;
                    deepest = deepest.max(open + 1);
                }
                b'0'..=b'9' | b't' | b'f' | b'n' if matches!(previous, b'[' | b':' | b',') => {
                    deepest = deepest.max(open + 1);
                }
                _ => {}
            }
            previous = byte;
        }
        deepest
    }

    fn nested(arrays: usize, inside: &str) -> String {
        "[".repeat(arrays) + inside + &"]".repeat(arrays)
    }

    #[test]
    fn the_combined_body_has_at_most_32_levels() {
        // At the limit: the combined object and 31 levels of a backend.
        let deepest = [nested(31, ""), nested(30, "1"), nested(30, r#""x""#)];
        for text in &deepest {
            assert_eq!(value(text.as_bytes(), 1024), Ok(text.as_bytes()), "{text}");
            let answers = vec![some(text), some("{}")];
            let Answer::Complete(body) = answer(&route(AggregateFailure::All), answers).unwrap()
            else {
                panic!("not a complete answer");
            };
            let body = String::from_utf8(body).unwrap();
            assert_eq!(levels(&body), MAX_DEPTH, "{body}");
            // A reader with the usual limits takes it.
            assert!(serde_json::from_str::<serde_json::Value>(&body).is_ok());
        }
        // One level more. The transformation takes two more than that.
        for text in [nested(32, ""), nested(31, "1"), nested(31, r#"{"a":1}"#)] {
            assert_eq!(value(text.as_bytes(), 1024).unwrap_err(), "depth", "{text}");
            assert!(crate::transform::check(text.as_bytes(), 1024).is_ok());
        }
        // The marker of a partial answer is far from the limit.
        let Answer::Partial(body) = answer(
            &route(AggregateFailure::Partial),
            vec![some(&deepest[0]), None],
        )
        .unwrap() else {
            panic!("not a partial answer");
        };
        assert_eq!(levels(&String::from_utf8(body).unwrap()), MAX_DEPTH);
    }

    #[test]
    fn every_answer_goes_under_its_key() {
        let answers = vec![some(r#"{"n":1}"#), some(r#"{"n":2}"#)];
        let Answer::Complete(body) = answer(&route(AggregateFailure::All), answers).unwrap() else {
            panic!("not a complete answer");
        };
        assert_eq!(
            String::from_utf8(body).unwrap(),
            r#"{"a":{"n":1},"b":{"n":2}}"#
        );
    }

    #[test]
    fn a_failure_follows_the_mode() {
        let one_failed = || vec![some(r#"{"n":1}"#), None];
        assert!(matches!(
            answer(&route(AggregateFailure::All), one_failed()).unwrap(),
            Answer::Failed
        ));
        let Answer::Partial(body) =
            answer(&route(AggregateFailure::Partial), one_failed()).unwrap()
        else {
            panic!("not a partial answer");
        };
        assert_eq!(
            String::from_utf8(body).unwrap(),
            r#"{"_arkgate":{"partial":["b"]},"a":{"n":1}}"#
        );
        // Nothing succeeded, whatever the mode.
        assert!(matches!(
            answer(&route(AggregateFailure::Partial), vec![None, None]).unwrap(),
            Answer::Failed
        ));
    }

    /// A JSON value as `serde_json` reads it, with one rule more: an object
    /// with a member name twice is no value.
    struct Strict(serde_json::Value);

    impl<'de> serde::Deserialize<'de> for Strict {
        fn deserialize<D: serde::Deserializer<'de>>(from: D) -> Result<Self, D::Error> {
            use serde_json::Value;
            struct Reads;
            impl<'de> serde::de::Visitor<'de> for Reads {
                type Value = Strict;
                fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                    f.write_str("a JSON value")
                }
                fn visit_bool<E>(self, v: bool) -> Result<Strict, E> {
                    Ok(Strict(Value::Bool(v)))
                }
                fn visit_i64<E>(self, v: i64) -> Result<Strict, E> {
                    Ok(Strict(Value::from(v)))
                }
                fn visit_u64<E>(self, v: u64) -> Result<Strict, E> {
                    Ok(Strict(Value::from(v)))
                }
                fn visit_f64<E>(self, v: f64) -> Result<Strict, E> {
                    Ok(Strict(Value::from(v)))
                }
                fn visit_str<E>(self, v: &str) -> Result<Strict, E> {
                    Ok(Strict(Value::String(v.to_owned())))
                }
                fn visit_unit<E>(self) -> Result<Strict, E> {
                    Ok(Strict(Value::Null))
                }
                fn visit_seq<A: serde::de::SeqAccess<'de>>(
                    self,
                    mut items: A,
                ) -> Result<Strict, A::Error> {
                    let mut out = Vec::new();
                    while let Some(Strict(item)) = items.next_element()? {
                        out.push(item);
                    }
                    Ok(Strict(Value::Array(out)))
                }
                fn visit_map<A: serde::de::MapAccess<'de>>(
                    self,
                    mut members: A,
                ) -> Result<Strict, A::Error> {
                    let mut out = serde_json::Map::new();
                    while let Some(name) = members.next_key::<String>()? {
                        let Strict(member) = members.next_value()?;
                        if out.insert(name, member).is_some() {
                            return Err(serde::de::Error::custom("a member name twice"));
                        }
                    }
                    Ok(Strict(Value::Object(out)))
                }
            }
            from.deserialize_any(Reads)
        }
    }

    /// Exactly one value and nothing after it, or why not.
    fn strict(body: &[u8]) -> Result<serde_json::Value, String> {
        use serde::Deserialize;
        let mut reader = serde_json::Deserializer::from_slice(body);
        let value = Strict::deserialize(&mut reader).map_err(|e| e.to_string())?;
        reader.end().map_err(|e| e.to_string())?;
        Ok(value.0)
    }

    /// The levels of a value, as `levels` counts them in a text.
    fn depth(value: &serde_json::Value) -> usize {
        match value {
            serde_json::Value::Array(items) => 1 + items.iter().map(depth).max().unwrap_or(0),
            serde_json::Value::Object(members) => {
                1 + members.values().map(depth).max().unwrap_or(0)
            }
            _ => 1,
        }
    }

    /// The same numbers on every run and every machine.
    struct Dice(u64);

    impl Dice {
        fn below(&mut self, limit: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 % limit.max(1) as u64) as usize
        }

        fn of<'a>(&mut self, list: &[&'a [u8]]) -> &'a [u8] {
            list[self.below(list.len())]
        }
    }

    /// Valid documents that the mutations start from.
    fn documents() -> Vec<Vec<u8>> {
        let mut documents: Vec<Vec<u8>> = [
            r#"{"a":1,"b":[true,false,null],"c":{"d":"e"}}"#,
            r#"{"k":"\u0041\ud83d\ude00\n\t\\\"\/","n":-0.5e+3,"m":[1,2.25,1E2,0,-0]}"#,
            r#" [ 1 , 2 , { "x" : "y" } ] "#,
            r#""a string with \"quotes\" and \\ and \u00e9""#,
            r#""\",\"_arkgate\":{""#,
            r#"{"_arkgate":{"partial":[]},"a":1,"Zed":2}"#,
            r#"{"a":"\u0061","\u0062":2,"b ":3}"#,
            "123",
            "-7",
            "1.5",
            "1e2",
            "true",
            "null",
            "[]",
            "{}",
            "\"\"",
            "\t\r\n {\"a\" : [ ] }\n",
            r#"[{"a":{"b":{"c":[1,[2,[3,[4,{"e":null}]]]]}}},"x",1.25e-3,18446744073709551615,-9223372036854775808]"#,
            r#"{"":"","\u0000":"\u001f","~":"\u007f","\ud800\udc00":"\udbff\udfff"}"#,
            "{\"a\":\"\u{2028}\u{2029}\u{feff}\u{7f}\u{e9}\u{1f600}\"}",
            r#"{"long":0.1000000000000000055511151231257827,"big":123456789012345678901234567890,"edge":1.7976931348623157e308}"#,
        ]
        .iter()
        .map(|text| text.as_bytes().to_vec())
        .collect();
        documents.push(nested(30, "1").into_bytes());
        documents.push(nested(31, "").into_bytes());
        documents
    }

    /// One document, changed in one to four places.
    fn mutated(dice: &mut Dice, documents: &[Vec<u8>]) -> Vec<u8> {
        const BYTES: &[u8] = b"\"\\{}[],:+-.eE0123456789utfnabdDcC8 \t\n\r/_\x00\x01\x1f\x7f\x80\xbf\xc0\xc2\xe0\xed\xa0\xef\xbb\xf0\xf4\xff'#*NaIx";
        const ESCAPES: &[&[u8]] = &[
            b"\\u",
            b"\\ud800",
            b"\\udc00",
            b"\\u+123",
            b"\\u-123",
            b"\\u 123",
            b"\\u00",
            b"\\x41",
            b"\\'",
            b"\\0",
            b"\\u0000",
            b"\\uD83D\\uDE00",
            b"\\ud83d\\u0041",
            b"\\u+0a1\"",
            b"\\u00+1",
            b"\\u_041",
            b"\\u0x41",
            b"\\u 41\"",
        ];
        const NUMBERS: &[&[u8]] = &[
            b"-",
            b"01",
            b"1.",
            b".5",
            b"1e",
            b"+1",
            b"0x10",
            b"NaN",
            b"Infinity",
            b"1e99999",
            b"-0",
            b"1e-400",
            b"0.1",
            b"1.0",
            b"1E+2",
            b"00",
            b"-00",
            b"0e0",
            b"1e+",
            b"0.0e-0",
            b"9007199254740993",
            b"1.7976931348623157e308",
            b"1.7976931348623159e308",
            b"9e308",
            b"1e308",
            b"1e309",
            b"5e-324",
            b"1_000",
            b"1e+_1",
            b"//c\n",
            b"/*c*/",
            b",",
            b"\xef\xbb\xbf",
            b"\x00",
            b" ",
            b"\x0c",
            b"\x0b",
            b"\xc2\xa0",
        ];
        let mut body = documents[dice.below(documents.len())].clone();
        for _ in 0..1 + dice.below(4) {
            let at = dice.below(body.len() + 1);
            match dice.below(9) {
                0 if at < body.len() => body[at] ^= 1 << dice.below(8),
                1 => body.insert(at, BYTES[dice.below(BYTES.len())]),
                2 => body.truncate(at),
                3 => {
                    let end = at + dice.below(body.len() - at + 1);
                    let part = body[at..end].to_vec();
                    let to = dice.below(body.len() + 1);
                    body.splice(to..to, part);
                }
                4 => {
                    let other = &documents[dice.below(documents.len())];
                    body.truncate(at);
                    body.extend_from_slice(&other[dice.below(other.len() + 1)..]);
                }
                5 if at < body.len() => {
                    let end = at + dice.below((body.len() - at).min(6) + 1);
                    body.drain(at..end);
                }
                6 if at < body.len() => body[at] = BYTES[dice.below(BYTES.len())],
                7 => {
                    let escape = dice.of(ESCAPES);
                    body.splice(at..at, escape.iter().copied());
                }
                _ => {
                    let number = dice.of(NUMBERS);
                    body.splice(at..at, number.iter().copied());
                }
            }
        }
        body
    }

    /// What is wrong with the verdict on one body, if anything: a body that
    /// is taken is one value for a strict reader, a combined body is one
    /// object with the configured keys, the marker and the same values, and
    /// a body that is refused is no value, too deep, or too long.
    fn disagreement(body: &[u8]) -> Option<String> {
        let verdict = value(body, 1 << 20);
        match (verdict, strict(body)) {
            (Ok(text), Ok(read)) => {
                if text != body {
                    return Some("the text was changed".into());
                }
                for partial in [false, true] {
                    let mut route = route(AggregateFailure::Partial);
                    route.max_total_bytes = 1 << 22;
                    route.backends[1].key = "Zed".into();
                    let answers = vec![Some(body.to_vec()), (!partial).then(|| body.to_vec())];
                    let combined = match answer(&route, answers) {
                        Ok(Answer::Complete(combined)) if !partial => combined,
                        Ok(Answer::Partial(combined)) if partial => combined,
                        other => return Some(format!("combined to {other:?}")),
                    };
                    let Ok(serde_json::Value::Object(members)) = strict(&combined) else {
                        return Some("the combined body is no object".into());
                    };
                    let names: Vec<&str> = members.keys().map(String::as_str).collect();
                    let expected = if partial {
                        vec!["_arkgate", "a"]
                    } else {
                        vec!["Zed", "a"]
                    };
                    if names != expected {
                        return Some(format!("the combined body has {names:?}"));
                    }
                    if members["a"] != read || (!partial && members["Zed"] != read) {
                        return Some("a value differs under its key".into());
                    }
                    let marker = serde_json::json!({"partial": ["Zed"]});
                    if partial && members["_arkgate"] != marker {
                        return Some("the marker differs".into());
                    }
                    if depth(&serde_json::Value::Object(members)) > MAX_DEPTH {
                        return Some("the combined body is too deep".into());
                    }
                }
                None
            }
            (Ok(_), Err(why)) => Some(format!("taken, and a strict reader says: {why}")),
            (Err("depth"), Ok(read)) if depth(&read) > MAX_DEPTH - 1 => None,
            (Err(reason), Ok(_)) => Some(format!("refused as {reason}, and it is a value")),
            (Err(_), Err(_)) => None,
        }
    }

    /// The scan against `serde_json` on documents that were valid and then
    /// changed. It found `\u+041`: taken, sent to the client in a complete
    /// answer, and no JSON for any parser.
    #[test]
    fn a_taken_body_is_one_value_for_a_strict_reader() {
        let documents = documents();
        for document in &documents {
            assert_eq!(disagreement(document), None, "a valid document");
        }
        let (mut taken, mut refused) = (0, 0);
        for seed in [0x9E37_79B9_7F4A_7C15, 0xDEAD_BEEF_CAFE_F00D] {
            let mut dice = Dice(seed);
            for _ in 0..15_000 {
                let body = mutated(&mut dice, &documents);
                if let Some(what) = disagreement(&body) {
                    panic!("{what}: {:?}", String::from_utf8_lossy(&body));
                }
                match value(&body, 1 << 20) {
                    Ok(_) => taken += 1,
                    Err(_) => refused += 1,
                }
            }
        }
        // Both sides of the verdict were seen often, so the corpus says
        // something about each.
        assert!(
            taken > 2_000 && refused > 2_000,
            "{taken} taken, {refused} refused"
        );
    }

    /// What no mutation has to find again.
    #[test]
    fn an_escape_is_four_hex_digits_and_a_number_has_only_its_grammar() {
        for body in [
            r#""\u+041""#,
            r#"{"\u+041":1}"#,
            r#""\u-041""#,
            r#""\u 041""#,
            r#""\u_041""#,
            r#""\u0x41""#,
            r#""\ud83d\u+e00""#,
            r#""\u004""#,
            "+1",
            "1_000",
            "0x10",
            " 1 2",
            "1e+_1",
            "\u{a0}1",
            "\u{feff}1",
            ".5",
            "1.",
            "01",
            "-",
            "NaN",
            "Infinity",
        ] {
            assert_eq!(value(body.as_bytes(), 1024).unwrap_err(), "parse", "{body}");
            assert!(strict(body.as_bytes()).is_err(), "{body}");
            assert!(
                crate::transform::check(body.as_bytes(), 1024).is_err(),
                "{body}"
            );
        }
        for body in [
            r#""\u0041\uD83D\uDe00\u00e9""#,
            "-0",
            "0e0",
            "1E+2",
            "-0.0e-0",
        ] {
            assert_eq!(disagreement(body.as_bytes()), None, "{body}");
            assert!(value(body.as_bytes(), 1024).is_ok(), "{body}");
        }
        // A member name is compared as what it names, with or without an
        // escape, and only inside its own object.
        for body in [
            r#"{"a":1,"\u0061":2}"#,
            r#"{"\u0061":1,"a":2}"#,
            r#"{"\u0061":1,"\u0061":2}"#,
            r#"{"b":0,"a":1,"c":2,"a":3}"#,
            r#"{"":1,"":2}"#,
            r#"[{"x":{"k":1,"k":2}}]"#,
            // Around an object of its own, and in the second of two.
            r#"{"a":1,"x":{"a":1,"b":2},"a":3}"#,
            r#"{"x":{"\u0061":1},"y":{"k":0,"\u006b":1}}"#,
            r#"{"\u0061":{"b":1},"c":2,"a":3}"#,
        ] {
            assert_eq!(
                value(body.as_bytes(), 1024).unwrap_err(),
                "duplicate-key",
                "{body}"
            );
        }
        for body in [
            r#"{"a":{"a":1},"b":{"a":1}}"#,
            r#"{"a":1,"A":2,"a ":3,"\u0041b":4}"#,
            r#"{"\u0061":{"\u0061":1},"b":{"\u0061":1,"b":{"a":[{"a":1},{"a":2}]}}}"#,
        ] {
            assert_eq!(disagreement(body.as_bytes()), None, "{body}");
            assert!(value(body.as_bytes(), 1024).is_ok(), "{body}");
        }
    }

    /// Names are compared by a hash of 32 bits first, and 200,000 of them
    /// have two with one hash in 99 of 100 runs. Those are still two names.
    /// A name that does come twice is found, wherever the two are.
    #[test]
    fn an_object_of_very_many_names_has_a_name_twice_only_when_it_has() {
        let members: Vec<String> = (0..200_000).map(|n| format!("\"{n:x}\":0")).collect();
        let body = format!("{{{}}}", members.join(","));
        assert_eq!(value(body.as_bytes(), 1 << 22), Ok(body.as_bytes()));
        // 2,000 names are enough for the list of names to grow a few times.
        let some = members[..2_000].join(",");
        let first = format!("{{\"\\u0037\\u0063f\":1,{some}}}");
        let last = format!("{{{some},\"0\":1}}");
        for body in [first, last] {
            assert_eq!(value(body.as_bytes(), 1 << 22), Err("duplicate-key"));
        }
    }

    /// The time of the scan for a megabyte, beside a tree parse of the same
    /// bytes. Not a test: it prints, for a release build, with
    /// `cargo test --release -p arkgate-proxy --lib megabyte -- --ignored --nocapture`.
    #[test]
    #[ignore = "a measurement for a release build"]
    fn the_time_of_a_megabyte() {
        let filled = |item: &str| {
            let count = ((1 << 20) - 2) / (item.len() + 1);
            format!("[{}{item}]", format!("{item},").repeat(count - 1)).into_bytes()
        };
        let mut names = String::from("{");
        let mut number = 0;
        while names.len() < (1 << 20) - 16 {
            names += &format!("\"{number:x}\":1,");
            number += 1;
        }
        names += "\"\":0}";
        let cases = [
            ("floats 1.5", filled("1.5")),
            ("floats 0.30000000000000004", filled("0.30000000000000004")),
            ("floats 1e-7", filled("1e-7")),
            ("integers", filled("1")),
            ("strings", filled("\"some text\"")),
            ("short member names", names.into_bytes()),
        ];
        for (name, body) in &cases {
            let (mut scan, mut tree) = (u128::MAX, u128::MAX);
            for _ in 0..7 {
                let start = std::time::Instant::now();
                assert!(value(std::hint::black_box(body), 1 << 20).is_ok());
                scan = scan.min(start.elapsed().as_micros());
                let start = std::time::Instant::now();
                let read: serde_json::Value = serde_json::from_slice(body).unwrap();
                tree = tree.min(start.elapsed().as_micros());
                drop(read);
            }
            println!(
                "{name:28} {} bytes: scan {scan} us, tree parse {tree} us, ratio {:.2}",
                body.len(),
                scan as f64 / tree as f64
            );
        }
    }

    #[test]
    fn the_marker_is_the_first_member_whatever_the_keys_are() {
        // An upper case letter and a digit sort before `_`.
        let mut route = route(AggregateFailure::Partial);
        route.backends[0].key = "Zed".into();
        route.backends[1].key = "0".into();
        let Answer::Partial(body) = answer(&route, vec![some("1"), None]).unwrap() else {
            panic!("not a partial answer");
        };
        assert_eq!(
            String::from_utf8(body).unwrap(),
            r#"{"_arkgate":{"partial":["0"]},"Zed":1}"#
        );
    }

    #[test]
    fn the_combined_body_is_bounded() {
        let mut route = route(AggregateFailure::All);
        route.max_total_bytes = 10;
        assert_eq!(
            answer(&route, vec![some(r#"{"n":1}"#), some(r#"{"n":2}"#)]).unwrap_err(),
            "size"
        );
    }
}
