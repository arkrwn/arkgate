//! Compiled CRS subset.
//!
//! A [`Program`] is plain data produced by the offline importer. Preparing it
//! compiles every expression once. Evaluation takes one complete
//! [`Transaction`] and scores each rule at most once.
// contract
pub mod transaction;
pub mod transform;

use crate::{EngineError, ir::Pattern};
use aho_corasick::AhoCorasick;
use regex::bytes::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use std::{collections::HashSet, num::NonZeroU32};

pub use transaction::Transaction;
pub use transform::Transform;

/// Upper bound on the compiled size of one imported expression, in bytes.
pub const REGEX_SIZE_LIMIT: usize = 64 << 20;

/// Upper bound on the lazy DFA cache of one imported expression, in bytes.
pub const REGEX_DFA_SIZE_LIMIT: usize = 16 << 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Variable {
    Args,
    ArgsNames,
    ArgsGet,
    ArgsGetNames,
    RequestCookies,
    RequestCookiesNames,
    RequestHeaders,
    RequestHeadersNames,
    RequestFilename,
    RequestBasename,
    RequestUri,
    RequestUriRaw,
    RequestLine,
    RequestMethod,
    RequestProtocol,
    QueryString,
    RequestBody,
    /// The parser chosen for the request body, or empty.
    ReqbodyProcessor,
    XmlText,
    XmlAttributes,
    ResponseStatus,
    ResponseHeaders,
    ResponseBody,
}

impl Variable {
    pub fn is_response(self) -> bool {
        matches!(
            self,
            Self::ResponseStatus | Self::ResponseHeaders | Self::ResponseBody
        )
    }

    /// True when the value exists only after the body was read.
    pub fn needs_body(self) -> bool {
        matches!(
            self,
            Self::Args
                | Self::ArgsNames
                | Self::RequestBody
                | Self::XmlText
                | Self::XmlAttributes
                | Self::ResponseBody
        )
    }

    /// True when entries carry names that a key can select.
    pub fn is_keyed(self) -> bool {
        matches!(
            self,
            Self::Args
                | Self::ArgsNames
                | Self::ArgsGet
                | Self::ArgsGetNames
                | Self::RequestCookies
                | Self::RequestCookiesNames
                | Self::RequestHeaders
                | Self::RequestHeadersNames
                | Self::ResponseHeaders
        )
    }
}

/// Selects entries of a keyed collection by name.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Key {
    /// Compared without regard to ASCII case.
    Name(String),
    Pattern(Pattern),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Selector {
    pub variable: Variable,
    pub key: Option<Key>,
    /// Test the number of selected entries, not their values.
    pub count: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Operator {
    Rx(Pattern),
    /// Phrases found anywhere in the value, without regard to ASCII case.
    Pm(Vec<String>),
    Streq(String),
    Contains(String),
    BeginsWith(String),
    EndsWith(String),
    /// The value occurs inside the operand.
    Within(String),
    Eq(i64),
    Gt(i64),
    Ge(i64),
    Lt(i64),
    Le(i64),
    /// A byte outside every inclusive range is present.
    ValidateByteRange(Vec<(u8, u8)>),
    /// The value is not valid UTF-8.
    ValidateUtf8Encoding,
}

/// One condition. A rule matches when every link of its chain matches.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Link {
    pub include: Vec<Selector>,
    pub exclude: Vec<Selector>,
    pub transforms: Vec<Transform>,
    pub operator: Operator,
    pub negated: bool,
    /// Also test the value before and between transformations.
    pub multi_match: bool,
    /// Targets that a control rule takes away for some messages.
    pub removals: Vec<Removal>,
}

/// Drops every selector of `variable` while all of `when` match.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Removal {
    pub variable: Variable,
    pub when: Vec<Link>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub id: NonZeroU32,
    pub phase: u8,
    pub links: Vec<Link>,
    /// The rule is skipped when every link of any one entry matches.
    pub unless: Vec<Vec<Link>>,
    pub points: NonZeroU32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Program {
    pub inbound: NonZeroU32,
    pub outbound: NonZeroU32,
    pub rules: Vec<Rule>,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct Score {
    pub points: u32,
    pub matched: Vec<NonZeroU32>,
    pub blocked: bool,
}

enum Test {
    Rx(Regex),
    Pm(AhoCorasick),
    Plain(Operator),
}

struct PreparedSelector {
    variable: Variable,
    key: Option<PreparedKey>,
    count: bool,
}

enum PreparedKey {
    Name(Vec<u8>),
    Pattern(Regex),
}

struct PreparedLink {
    include: Vec<PreparedSelector>,
    exclude: Vec<PreparedSelector>,
    transforms: Vec<Transform>,
    test: Test,
    negated: bool,
    multi_match: bool,
    removals: Vec<(Variable, Vec<PreparedLink>)>,
}

struct PreparedRule {
    response: bool,
    links: Vec<PreparedLink>,
    unless: Vec<Vec<PreparedLink>>,
}

pub struct Prepared {
    program: Program,
    rules: Vec<PreparedRule>,
}

fn regex(pattern: &Pattern) -> Result<Regex, EngineError> {
    RegexBuilder::new(&pattern.source)
        .unicode(false)
        .dot_matches_new_line(true)
        .size_limit(REGEX_SIZE_LIMIT)
        .dfa_size_limit(REGEX_DFA_SIZE_LIMIT)
        .build()
        .map_err(|error| EngineError::InvalidPattern {
            pattern: pattern.source.clone(),
            message: error.to_string(),
        })
}

fn selector(spec: &Selector, response: bool) -> Result<PreparedSelector, EngineError> {
    if spec.variable.is_response() != response {
        return Err(EngineError::Rejected("CRS variable outside rule phase"));
    }
    if spec.key.is_some() && !spec.variable.is_keyed() {
        return Err(EngineError::Rejected("CRS key on unkeyed variable"));
    }
    let key = match &spec.key {
        None => None,
        Some(Key::Name(name)) => Some(PreparedKey::Name(name.as_bytes().to_vec())),
        Some(Key::Pattern(pattern)) => Some(PreparedKey::Pattern(regex(pattern)?)),
    };
    Ok(PreparedSelector {
        variable: spec.variable,
        key,
        count: spec.count,
    })
}

impl PreparedSelector {
    fn selects(&self, name: &[u8]) -> bool {
        match &self.key {
            None => true,
            Some(PreparedKey::Name(key)) => name.eq_ignore_ascii_case(key),
            Some(PreparedKey::Pattern(pattern)) => pattern.is_match(name),
        }
    }
}

/// C `atoi`: leading space, an optional sign, then digits. Anything else is 0.
fn atoi(value: &[u8]) -> i64 {
    let value = value.trim_ascii_start();
    let (negative, digits) = match value.first() {
        Some(b'-') => (true, &value[1..]),
        Some(b'+') => (false, &value[1..]),
        _ => (false, value),
    };
    let number = digits
        .iter()
        .take_while(|b| b.is_ascii_digit())
        .fold(0i64, |acc, b| {
            acc.saturating_mul(10).saturating_add(i64::from(b - b'0'))
        });
    if negative { -number } else { number }
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    needle.is_empty() || haystack.windows(needle.len()).any(|w| w == needle)
}

impl Test {
    fn matches(&self, value: &[u8]) -> bool {
        let op = match self {
            Self::Rx(regex) => return regex.is_match(value),
            Self::Pm(phrases) => return phrases.is_match(value),
            Self::Plain(op) => op,
        };
        match op {
            Operator::Streq(operand) => value == operand.as_bytes(),
            Operator::Contains(operand) => contains(value, operand.as_bytes()),
            Operator::BeginsWith(operand) => value.starts_with(operand.as_bytes()),
            Operator::EndsWith(operand) => value.ends_with(operand.as_bytes()),
            Operator::Within(operand) => contains(operand.as_bytes(), value),
            Operator::Eq(operand) => atoi(value) == *operand,
            Operator::Gt(operand) => atoi(value) > *operand,
            Operator::Ge(operand) => atoi(value) >= *operand,
            Operator::Lt(operand) => atoi(value) < *operand,
            Operator::Le(operand) => atoi(value) <= *operand,
            Operator::ValidateByteRange(ranges) => value
                .iter()
                .any(|b| !ranges.iter().any(|(low, high)| (low..=high).contains(&b))),
            Operator::ValidateUtf8Encoding => std::str::from_utf8(value).is_err(),
            Operator::Rx(_) | Operator::Pm(_) => false,
        }
    }
}

impl PreparedLink {
    fn hit(&self, value: &[u8]) -> bool {
        let test = |v: &[u8]| self.test.matches(v) != self.negated;
        if self.multi_match && test(value) {
            return true;
        }
        let mut current = value.to_vec();
        for transform in &self.transforms {
            let next = transform.apply(&current);
            if self.multi_match && next != current && test(&next) {
                return true;
            }
            current = next;
        }
        !self.multi_match && test(&current)
    }

    fn matches(&self, tx: &Transaction) -> bool {
        let removed: Vec<Variable> = self
            .removals
            .iter()
            .filter(|(_, when)| when.iter().all(|link| link.matches(tx)))
            .map(|(variable, _)| *variable)
            .collect();
        self.include.iter().any(|selector| {
            if removed.contains(&selector.variable) {
                return false;
            }
            let mut count = 0usize;
            let found = tx.any(selector.variable, |name, value| {
                let excluded = self
                    .exclude
                    .iter()
                    .any(|e| e.variable == selector.variable && e.selects(name));
                if excluded || !selector.selects(name) {
                    return false;
                }
                count += 1;
                !selector.count && self.hit(value)
            });
            if selector.count {
                self.hit(count.to_string().as_bytes())
            } else {
                found
            }
        })
    }
}

/// Conditions nest through removals. Real rule sets use one level.
const MAX_NESTING: u8 = 4;

fn prepare_links(
    links: &[Link],
    response: bool,
    depth: u8,
) -> Result<Vec<PreparedLink>, EngineError> {
    if links.is_empty() {
        return Err(EngineError::Rejected("CRS rule without a condition"));
    }
    if depth > MAX_NESTING {
        return Err(EngineError::Rejected("CRS condition nesting"));
    }
    let mut out = Vec::with_capacity(links.len());
    for link in links {
        if link.include.is_empty() {
            return Err(EngineError::Rejected("CRS condition without a target"));
        }
        let side = |list: &[Selector]| {
            list.iter()
                .map(|s| selector(s, response))
                .collect::<Result<Vec<_>, _>>()
        };
        let test = match &link.operator {
            Operator::Rx(pattern) => Test::Rx(regex(pattern)?),
            Operator::Pm(phrases) => Test::Pm(
                AhoCorasick::builder()
                    .ascii_case_insensitive(true)
                    .build(phrases)
                    .map_err(|_| EngineError::Rejected("CRS phrase list"))?,
            ),
            other => Test::Plain(other.clone()),
        };
        let mut removals = Vec::with_capacity(link.removals.len());
        for removal in &link.removals {
            let when = prepare_links(&removal.when, response, depth + 1)?;
            removals.push((removal.variable, when));
        }
        out.push(PreparedLink {
            include: side(&link.include)?,
            exclude: side(&link.exclude)?,
            transforms: link.transforms.clone(),
            test,
            negated: link.negated,
            multi_match: link.multi_match,
            removals,
        });
    }
    Ok(out)
}

impl Program {
    pub fn prepare(self) -> Result<Prepared, EngineError> {
        let mut seen = HashSet::new();
        let mut rules = Vec::with_capacity(self.rules.len());
        for rule in &self.rules {
            if !seen.insert(rule.id) {
                return Err(EngineError::Rejected("duplicate CRS rule"));
            }
            let response = match rule.phase {
                1 | 2 => false,
                3 | 4 => true,
                _ => return Err(EngineError::Rejected("CRS rule phase")),
            };
            let mut unless = Vec::with_capacity(rule.unless.len());
            for condition in &rule.unless {
                unless.push(prepare_links(condition, response, 1)?);
            }
            rules.push(PreparedRule {
                response,
                links: prepare_links(&rule.links, response, 0)?,
                unless,
            });
        }
        Ok(Prepared {
            program: self,
            rules,
        })
    }
}

impl Prepared {
    /// Scores the rules of the transaction's direction.
    ///
    /// An empty collection never matches, including for a negated operator.
    /// The result says nothing about parts the transaction marks incomplete.
    pub fn evaluate(&self, tx: &Transaction) -> Score {
        let threshold = if tx.is_response() {
            self.program.outbound
        } else {
            self.program.inbound
        };
        let mut points = 0u32;
        let mut matched = Vec::new();
        let all = |links: &[PreparedLink]| links.iter().all(|link| link.matches(tx));
        for (rule, prepared) in self.program.rules.iter().zip(&self.rules) {
            if prepared.response == tx.is_response()
                && all(&prepared.links)
                && !prepared.unless.iter().any(|condition| all(condition))
            {
                points = points.saturating_add(rule.points.get());
                matched.push(rule.id);
            }
        }
        Score {
            points,
            matched,
            blocked: points >= threshold.get(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::xml;

    fn n(value: u32) -> NonZeroU32 {
        NonZeroU32::new(value).unwrap()
    }

    fn sel(variable: Variable) -> Selector {
        Selector {
            variable,
            key: None,
            count: false,
        }
    }

    fn named(variable: Variable, name: &str) -> Selector {
        Selector {
            key: Some(Key::Name(name.into())),
            ..sel(variable)
        }
    }

    fn link(include: Vec<Selector>, operator: Operator) -> Link {
        Link {
            include,
            exclude: vec![],
            transforms: vec![],
            operator,
            negated: false,
            multi_match: false,
            removals: vec![],
        }
    }

    fn rx(source: &str) -> Operator {
        Operator::Rx(Pattern {
            source: source.into(),
        })
    }

    fn rule(id: u32, links: Vec<Link>) -> Rule {
        Rule {
            id: n(id),
            phase: 2,
            links,
            unless: vec![],
            points: n(5),
        }
    }

    fn program(rules: Vec<Rule>) -> Prepared {
        let program = Program {
            inbound: n(5),
            outbound: n(4),
            rules,
        };
        let json = serde_json::to_string(&program).unwrap();
        assert_eq!(serde_json::from_str::<Program>(&json).unwrap(), program);
        program.prepare().unwrap()
    }

    fn request(uri: &str, headers: &[(&str, &str)], body: Option<&str>) -> Transaction {
        let headers: Vec<_> = headers
            .iter()
            .map(|(k, v)| (k.to_string(), v.as_bytes().to_vec()))
            .collect();
        Transaction::request(
            "GET",
            uri.as_bytes(),
            "HTTP/1.1",
            &headers,
            body.map(str::as_bytes),
            xml::Limits::default(),
        )
    }

    fn ids(engine: &Prepared, tx: &Transaction) -> Vec<u32> {
        engine
            .evaluate(tx)
            .matched
            .iter()
            .map(|id| id.get())
            .collect()
    }

    #[test]
    fn one_rule_scores_once_across_mixed_targets() {
        let mut mixed = link(
            vec![
                sel(Variable::Args),
                sel(Variable::RequestCookies),
                sel(Variable::XmlText),
                sel(Variable::XmlAttributes),
            ],
            rx("(?i)<script"),
        );
        mixed.transforms = vec![Transform::UrlDecodeUni, Transform::HtmlEntityDecode];
        let engine = program(vec![rule(1, vec![mixed])]);
        let xml = [
            ("Content-Type", "application/xml"),
            ("Cookie", "c=%3CScript"),
        ];
        let tx = request(
            "/?a=%26lt%3Bscript",
            &xml,
            Some("<a b='&lt;script'>&lt;script</a>"),
        );
        let score = engine.evaluate(&tx);
        assert_eq!(score.points, 5);
        assert_eq!(score.matched, [n(1)]);
        assert!(score.blocked);
        for (uri, headers, body) in [
            ("/?a=%26lt%3Bscript", vec![], None),
            ("/", vec![("Cookie", "c=%3CScript")], None),
            (
                "/",
                vec![("Content-Type", "text/xml")],
                Some("<a>&lt;script</a>"),
            ),
            (
                "/",
                vec![("Content-Type", "text/xml")],
                Some("<a b='&lt;script'/>"),
            ),
        ] {
            assert_eq!(ids(&engine, &request(uri, &headers, body)), [1], "{uri}");
        }
        assert!(ids(&engine, &request("/?a=script", &[], None)).is_empty());
        // The same text in a body that is not XML is not an XML value.
        let plain = request(
            "/",
            &[("Content-Type", "text/plain")],
            Some("<a><script</a>"),
        );
        assert!(ids(&engine, &plain).is_empty());
    }

    #[test]
    fn keys_exclusions_and_counts() {
        let mut headers = link(
            vec![sel(Variable::RequestHeaders)],
            Operator::Contains("bad".into()),
        );
        headers.exclude = vec![named(Variable::RequestHeaders, "Referer")];
        let mut cookies = link(
            vec![sel(Variable::RequestCookies)],
            Operator::Streq("evil".into()),
        );
        cookies.exclude = vec![Selector {
            key: Some(Key::Pattern(Pattern {
                source: "^__utm".into(),
            })),
            ..sel(Variable::RequestCookies)
        }];
        let agent = link(
            vec![named(Variable::RequestHeaders, "user-agent")],
            Operator::Pm(vec!["Nikto".into(), "sqlmap".into()]),
        );
        let missing = link(
            vec![Selector {
                count: true,
                ..named(Variable::RequestHeaders, "Host")
            }],
            Operator::Eq(0),
        );
        let engine = program(vec![
            rule(1, vec![headers]),
            rule(2, vec![cookies]),
            rule(3, vec![agent]),
            rule(4, vec![missing]),
        ]);
        let tx = request(
            "/",
            &[
                ("REFERER", "bad"),
                ("Cookie", "__utma=evil; x=ok"),
                ("User-Agent", "Mozilla NIKTO/2"),
                ("host", "example.com"),
            ],
            None,
        );
        assert_eq!(ids(&engine, &tx), [3]);
        let tx = request("/", &[("X-Other", "is bad"), ("Cookie", "x=evil")], None);
        assert_eq!(ids(&engine, &tx), [1, 2, 4]);
    }

    #[test]
    fn chains_negation_and_empty_collections() {
        let mut not_get = link(
            vec![sel(Variable::RequestMethod)],
            Operator::Within("POST PUT".into()),
        );
        not_get.negated = true;
        let mut no_agent = link(
            vec![named(Variable::RequestHeaders, "User-Agent")],
            Operator::Streq("ok".into()),
        );
        no_agent.negated = true;
        let engine = program(vec![
            rule(1, vec![not_get.clone(), no_agent.clone()]),
            rule(2, vec![no_agent]),
            rule(3, vec![not_get]),
        ]);
        // A missing header gives a negated operator nothing to match.
        assert_eq!(ids(&engine, &request("/", &[], None)), [3]);
        let tx = request("/", &[("User-Agent", "other")], None);
        assert_eq!(ids(&engine, &tx), [1, 2, 3]);
        assert_eq!(engine.evaluate(&tx).points, 15);
    }

    #[test]
    fn control_conditions_remove_targets_and_skip_rules() {
        // The path is only inspected when it holds a byte outside the safe set.
        let mut safe_path = link(
            vec![sel(Variable::RequestFilename)],
            Operator::ValidateByteRange(vec![(45, 57), (65, 90), (95, 95), (97, 122)]),
        );
        safe_path.negated = true;
        let mut keyword = link(
            vec![sel(Variable::ArgsGet), sel(Variable::RequestFilename)],
            Operator::Pm(vec!["document.cookie".into()]),
        );
        keyword.removals = vec![Removal {
            variable: Variable::RequestFilename,
            when: vec![safe_path],
        }];
        let json = link(
            vec![sel(Variable::ReqbodyProcessor)],
            Operator::Streq("JSON".into()),
        );
        let mut escape = rule(2, vec![link(vec![sel(Variable::ArgsGet)], rx(r"\\u00"))]);
        escape.unless = vec![vec![json]];
        let engine = program(vec![rule(1, vec![keyword]), escape]);
        assert!(ids(&engine, &request("/get/document.cookie", &[], None)).is_empty());
        assert_eq!(
            ids(&engine, &request("/get/document.cookie%3C", &[], None)),
            [1]
        );
        assert_eq!(
            ids(&engine, &request("/x?a=document.cookie", &[], None)),
            [1]
        );
        let uri = "/?a=%5Cu0061";
        assert_eq!(ids(&engine, &request(uri, &[], None)), [2]);
        let body = [("Content-Type", "application/vnd.api+json")];
        assert!(ids(&engine, &request(uri, &body, Some("{}"))).is_empty());
    }

    #[test]
    fn multi_match_tests_each_changed_stage() {
        let mut staged = link(vec![sel(Variable::ArgsGet)], Operator::Streq("A B".into()));
        staged.transforms = vec![Transform::UrlDecodeUni, Transform::Lowercase];
        let mut multi = staged.clone();
        multi.multi_match = true;
        let engine = program(vec![rule(1, vec![staged]), rule(2, vec![multi])]);
        assert_eq!(ids(&engine, &request("/?x=A%2520B", &[], None)), [2]);
        assert!(ids(&engine, &request("/?x=a+b", &[], None)).is_empty());
    }

    #[test]
    fn numeric_byte_range_and_utf8_operators() {
        let mut long = link(vec![sel(Variable::ArgsGet)], Operator::Gt(3));
        long.transforms = vec![Transform::Length];
        let bytes = link(
            vec![sel(Variable::RequestUriRaw)],
            Operator::ValidateByteRange(vec![(32, 36), (38, 126)]),
        );
        let utf8 = link(vec![sel(Variable::ArgsGet)], Operator::ValidateUtf8Encoding);
        let engine = program(vec![
            rule(1, vec![long]),
            rule(2, vec![bytes]),
            rule(3, vec![utf8]),
        ]);
        assert_eq!(ids(&engine, &request("/?a=abcd", &[], None)), [1]);
        assert_eq!(ids(&engine, &request("/?a=%ff", &[], None)), [2, 3]);
        assert!(ids(&engine, &request("/?a=abc", &[], None)).is_empty());
        assert_eq!(atoi(b" -12x"), -12);
        assert_eq!(atoi(b"x"), 0);
        assert_eq!(atoi(b"99999999999999999999"), i64::MAX);
    }

    #[test]
    fn response_rules_use_the_outbound_threshold() {
        let mut leak = rule(
            9,
            vec![link(
                vec![sel(Variable::ResponseBody)],
                rx("(?i)sql syntax"),
            )],
        );
        leak.phase = 4;
        leak.points = n(4);
        let engine = program(vec![
            rule(1, vec![link(vec![sel(Variable::RequestBody)], rx("x"))]),
            leak,
        ]);
        let response = Transaction::response(500, &[], Some(b"SQL syntax error"));
        let score = engine.evaluate(&response);
        assert_eq!((score.points, score.blocked), (4, true));
        assert!(ids(&engine, &request("/", &[], Some("SQL syntax x"))) == [1]);
    }

    #[test]
    fn invalid_programs_fail_before_evaluation() {
        let good = || rule(1, vec![link(vec![sel(Variable::Args)], rx("a"))]);
        let reject = |rules: Vec<Rule>| {
            let program = Program {
                inbound: n(5),
                outbound: n(4),
                rules,
            };
            assert!(program.prepare().is_err());
        };
        reject(vec![good(), good()]);
        reject(vec![rule(
            1,
            vec![link(vec![sel(Variable::Args)], rx("("))],
        )]);
        reject(vec![rule(1, vec![])]);
        let mut empty_condition = good();
        empty_condition.unless = vec![vec![]];
        reject(vec![empty_condition]);
        reject(vec![rule(1, vec![link(vec![], rx("a"))])]);
        reject(vec![rule(
            1,
            vec![link(vec![sel(Variable::ResponseBody)], rx("a"))],
        )]);
        reject(vec![rule(
            1,
            vec![link(vec![named(Variable::RequestBody, "x")], rx("a"))],
        )]);
        let mut phase = good();
        phase.phase = 5;
        reject(vec![phase]);
    }
}
