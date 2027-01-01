//! Compiled CRS subset.
//!
//! A [`Program`] is plain data produced by the offline importer. Preparing it
//! compiles every expression once. Evaluation takes one complete
//! [`Transaction`] and scores each rule at most once.
// contract
pub mod analysis;
pub mod transaction;
pub mod transform;

use crate::{EngineError, ir::Pattern};
use aho_corasick::AhoCorasick;
use regex::bytes::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use std::{
    cell::{Cell, RefCell},
    collections::{HashMap, HashSet},
    num::NonZeroU32,
    rc::Rc,
    sync::RwLock,
};

pub use transaction::Transaction;
pub use transform::Transform;

/// The highest paranoia level a rule can carry.
pub const MAX_LEVEL: u8 = 4;

pub(crate) fn first_level() -> u8 {
    1
}

pub(crate) fn is_first_level(level: &u8) -> bool {
    *level == 1
}

/// The paranoia levels one evaluation runs at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Levels {
    /// Rules above this level are not evaluated.
    pub detection: u8,
    /// Only the scores up to this level are compared with the threshold.
    pub blocking: u8,
}

impl Levels {
    /// Every rule of the program runs and counts.
    pub const ALL: Self = Self {
        detection: MAX_LEVEL,
        blocking: MAX_LEVEL,
    };

    /// Whether both levels are from 1 to [`MAX_LEVEL`] and the blocking
    /// level does not exceed the detection level.
    pub fn valid(self) -> bool {
        1 <= self.blocking && self.blocking <= self.detection && self.detection <= MAX_LEVEL
    }
}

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
    /// The number of body bytes received.
    RequestBodyLength,
    XmlText,
    XmlAttributes,
    /// File names of uploads in a multipart body, keyed by field name.
    Files,
    FilesNames,
    /// The total size of uploaded file contents.
    FilesCombinedSize,
    /// The summed length of the names and values of the query and form
    /// arguments, as one number.
    ArgsCombinedSize,
    /// Header lines of multipart parts, keyed by field name.
    MultipartPartHeaders,
    ResponseStatus,
    ResponseHeaders,
    ResponseBody,
    /// The values that matched the previous link of a chain, as transformed there.
    MatchedVars,
    /// The last value that matched in the previous link of a chain, as transformed there.
    MatchedVar,
    /// The values that the previous link of a chain derived from its matches.
    Derived,
}

impl Variable {
    pub fn is_response(self) -> bool {
        matches!(
            self,
            Self::ResponseStatus | Self::ResponseHeaders | Self::ResponseBody
        )
    }

    /// True for values that come from the previous link, not the message.
    pub fn is_chain(self) -> bool {
        matches!(self, Self::MatchedVars | Self::MatchedVar | Self::Derived)
    }

    /// True when the value exists only after the body was read.
    pub fn needs_body(self) -> bool {
        matches!(
            self,
            Self::Args
                | Self::ArgsNames
                | Self::RequestBody
                | Self::RequestBodyLength
                | Self::XmlText
                | Self::XmlAttributes
                | Self::Files
                | Self::FilesNames
                | Self::FilesCombinedSize
                | Self::ArgsCombinedSize
                | Self::MultipartPartHeaders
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
                | Self::Files
                | Self::FilesNames
                | Self::MultipartPartHeaders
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
    /// Every value matches.
    UnconditionalMatch,
    /// A percent sign is not followed by two hexadecimal digits somewhere
    /// in a value that is not empty.
    ValidateUrlEncoding,
    /// The SQL injection tokenizer reports a known fingerprint.
    DetectSqli,
    /// The XSS tokenizer reports a dangerous tag, attribute or URL. Event
    /// handler and namespace attribute names are compared exactly, as the
    /// reference engine does.
    DetectXss,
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
    /// What each match hands to `Derived` in the next link. Empty for nothing.
    pub derive: Vec<Piece>,
    /// Read the text operand from the first value of this request header.
    /// A missing header gives an empty operand.
    pub operand_header: Option<String>,
    /// A fact from the importer about an expression: every value it matches
    /// contains at least one of these bytes. Empty when nothing is known.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required: Vec<u8>,
    /// How the operand and the handed on values of this link are built when
    /// they are not the plain ones. Absent for the plain case.
    #[serde(default, skip_serializing_if = "Flow::is_plain")]
    pub flow: Flow,
}

/// How a link collects the values that it hands to the next link.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Gather {
    /// One value for each match.
    #[default]
    Each,
    /// One value for each entry name. A later match of a name replaces the
    /// earlier one, as a `tx` variable named after the entry does.
    Keyed,
    /// For each entry name, the number of times it matched, as a number.
    Count,
}

impl Gather {
    fn is_each(&self) -> bool {
        *self == Self::Each
    }
}

/// The parts of a link that read or hand on values in a way that the plain
/// fields do not describe.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Flow {
    /// Text put in front of the operand that `operand_header` or
    /// `operand_arg` reads.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub operand_prefix: String,
    /// Read the text operand from the first argument with this name,
    /// without regard to case. A missing argument gives an empty operand.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operand_arg: Option<String>,
    /// The operand of the match is the value that the previous link built
    /// from the same match with `derive_operand`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub operand_derived: bool,
    /// What each match hands on as the operand of the next link.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub derive_operand: Vec<Piece>,
    #[serde(default, skip_serializing_if = "Gather::is_each")]
    pub gather: Gather,
}

fn is_false(value: &bool) -> bool {
    !*value
}

impl Flow {
    fn is_plain(&self) -> bool {
        *self == Self::default()
    }
}

/// The most entry names that one link keeps apart when it gathers by name.
/// Past it the link hands on one more value that makes a numeric or a
/// suffix test succeed, so that a request with that many names is never
/// waved through. The arguments of one request are already bounded by the
/// size limits of the body.
pub const MAX_GATHERED_NAMES: usize = 16384;

/// The value handed on when a link met more names than it keeps apart.
const GATHER_OVERFLOW: &[u8] = b"4294967295";

/// One part of a derived value.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Piece {
    Text(String),
    /// A capture group of the expression, or nothing when it did not take part.
    Group(u8),
    /// The whole value in the form that matched.
    Value,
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
    /// A match exposes a parsed body as raw bytes to the rules that follow.
    pub forces_request_body: bool,
    pub points: NonZeroU32,
    /// The paranoia level, 1 to [`MAX_LEVEL`]. Level 1 is not written, so
    /// a program of level 1 rules keeps the form it had before levels.
    #[serde(default = "first_level", skip_serializing_if = "is_first_level")]
    pub level: u8,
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
    /// The points of every matched rule.
    pub points: u32,
    /// The points by paranoia level, level 1 first.
    pub levels: [u32; MAX_LEVEL as usize],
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
    derive: Vec<Piece>,
    operand_header: Option<Vec<u8>>,
    operand_prefix: Vec<u8>,
    operand_arg: Option<Vec<u8>>,
    operand_derived: bool,
    derive_operand: Vec<Piece>,
    gather: Gather,
    /// Visit every value because the next link reads what matched here.
    collect: bool,
    /// Position of the transformation list among the distinct lists of the program.
    pipeline: usize,
    /// One pass over all values of a selector can rule a match out.
    screen: bool,
    /// The first condition of a rule. It runs for every message.
    first: bool,
    /// Bytes of which a matching value has at least one, as a bit per byte.
    required: Option<[u64; 4]>,
    /// The operator reads a value as a whole, so the joined text cannot be
    /// scanned. The screen then only looks at the required bytes.
    whole_values: bool,
    /// For each included selector, its position among the distinct
    /// combinations of a selector and the exclusions that apply to it.
    sources: Vec<usize>,
    /// The transformation lists whose results are tested, as a position
    /// among the distinct lists and a length. One entry, or one per prefix
    /// for a multi match link.
    stages: Vec<(usize, usize)>,
}

/// Applies a transformation list, skipping steps that change nothing.
fn transformed(transforms: &[Transform], value: &[u8]) -> Vec<u8> {
    let mut current = value.to_vec();
    for transform in transforms {
        if !transform.keeps(&current) {
            current = transform.apply(&current);
        }
    }
    current
}

/// Transformed values, by address, length and transformation list.
type Values = HashMap<(usize, usize, usize), Rc<Vec<u8>>>;
/// Texts of all values of a selector, by selector and transformation list.
type Lines = HashMap<(usize, usize), Rc<Text>>;

/// All values of a selector on separate lines, and which bytes occur.
#[derive(Default)]
struct Text {
    bytes: Vec<u8>,
    /// One bit per byte value that occurs. The line feed that ends each
    /// value counts, so a fact that names the line feed never skips a scan.
    present: [u64; 4],
}

impl Text {
    fn new(bytes: Vec<u8>) -> Self {
        let mut seen = [false; 256];
        for &byte in &bytes {
            seen[usize::from(byte)] = true;
        }
        let mut present = [0u64; 4];
        for byte in 0..=255u8 {
            if seen[usize::from(byte)] {
                let (word, mask) = bit(byte);
                present[word] |= mask;
            }
        }
        Self { bytes, present }
    }
}

/// The untransformed values of a selector that still have to be looked at,
/// and the byte classes they hold. Values already known to be clean are
/// left out.
#[derive(Default)]
struct Base {
    text: Rc<Text>,
    /// Where each value lies in the text, in visiting order.
    spans: Vec<(usize, usize)>,
    /// The classes of each value, in visiting order.
    summaries: Vec<transform::Summary>,
    /// The classes of all values together.
    all: transform::Summary,
}

impl Base {
    fn values(&self) -> impl Iterator<Item = &[u8]> {
        self.spans
            .iter()
            .map(|&(start, end)| &self.text.bytes[start..end])
    }
}

/// Longest value that is remembered as clean.
const CLEAN_VALUE_LIMIT: usize = 256;

/// Bytes of clean values kept per selector at most. When the limit is
/// reached the set starts again, so memory stays bounded whatever a
/// client sends.
const CLEAN_BYTES_LIMIT: usize = 4 << 20;

/// Bytes of clean values kept by one prepared program, over all selectors.
const CLEAN_TOTAL_LIMIT: usize = 64 << 20;

/// What one remembered value costs besides its bytes: the box, its place
/// in the table and the allocator's share.
const CLEAN_VALUE_COST: usize = 64;

/// Values of one selector that no screened condition matches.
///
/// A value enters only after a message in which every such condition was
/// evaluated on it without a match. The set holds the values themselves,
/// not a digest, so two values can never be taken for one another. It
/// belongs to one prepared program and is gone with it.
struct Clean {
    values: RwLock<(HashSet<Box<[u8]>>, usize)>,
    /// Bytes this selector may keep.
    limit: usize,
}

impl Clean {
    fn learn<'v>(&self, fresh: impl Iterator<Item = &'v [u8]>) {
        // Learning is an optimization. When another thread holds the set,
        // this message teaches nothing and nobody waits.
        let Ok(mut guard) = self.values.try_write() else {
            return;
        };
        for value in fresh.filter(|v| v.len() <= CLEAN_VALUE_LIMIT) {
            if guard.1 > self.limit {
                // A new table, so that the old one's memory is returned.
                guard.0 = HashSet::new();
                guard.1 = 0;
            }
            if guard.0.insert(value.into()) {
                guard.1 += value.len() + CLEAN_VALUE_COST;
            }
        }
    }
}

/// What the evaluator knows about each selector of a program.
struct Sources {
    /// The clean values of a selector, when they can be learned. That needs
    /// every screened condition on the selector to be the first condition
    /// of a rule, because only those run for every message.
    clean: Vec<Option<Clean>>,
    /// How many screened first conditions read each selector.
    expected: Vec<u32>,
}

fn bit(byte: u8) -> (usize, u64) {
    (usize::from(byte >> 6), 1 << (byte & 63))
}

/// Work that many rules share while one message is evaluated.
struct Cache<'p> {
    sources: &'p Sources,
    /// Per selector, how many screened first conditions found no match.
    passed: RefCell<Vec<u32>>,
    /// Per selector, whether a screened condition may have matched.
    suspect: RefCell<Vec<bool>>,
    /// Transformed values, by address, length and transformation list.
    values: RefCell<Values>,
    /// All transformed values of one selector on separate lines, by selector
    /// with its exclusions and transformation list.
    lines: RefCell<Lines>,
    /// The untransformed values of one selector.
    bases: RefCell<HashMap<usize, Rc<Base>>>,
}

/// What one link of a chain hands to the next.
#[derive(Default)]
struct Carry {
    matched: Vec<Vec<u8>>,
    derived: Vec<Vec<u8>>,
    /// The operand of each derived value, when the next link reads it.
    operands: Vec<Vec<u8>>,
    /// Position of each lowercase entry name among the gathered values.
    names: HashMap<Vec<u8>, usize>,
    counts: Vec<u64>,
    overflow: bool,
}

impl Carry {
    /// Keeps the value of the last match of an entry name.
    fn keyed(&mut self, name: &[u8], value: Vec<u8>) {
        let key = name.to_ascii_lowercase();
        if let Some(&at) = self.names.get(&key) {
            self.derived[at] = value;
        } else if self.names.len() < MAX_GATHERED_NAMES {
            self.names.insert(key, self.derived.len());
            self.derived.push(value);
        } else {
            self.overflow = true;
        }
    }

    /// Counts one more match of an entry name.
    fn count(&mut self, name: &[u8]) {
        let key = name.to_ascii_lowercase();
        if let Some(&at) = self.names.get(&key) {
            self.counts[at] = self.counts[at].saturating_add(1);
        } else if self.names.len() < MAX_GATHERED_NAMES {
            self.names.insert(key, self.counts.len());
            self.counts.push(1);
        } else {
            self.overflow = true;
        }
    }

    /// Turns what was gathered by name into the values for the next link.
    fn settle(&mut self, gather: Gather) {
        if gather == Gather::Count {
            self.derived = self
                .counts
                .iter()
                .map(|n| n.to_string().into_bytes())
                .collect();
        }
        if self.overflow {
            self.derived.push(GATHER_OVERFLOW.to_vec());
        }
    }
}

struct PreparedRule {
    response: bool,
    links: Vec<PreparedLink>,
    unless: Vec<Vec<PreparedLink>>,
}

pub struct Prepared {
    program: Program,
    rules: Vec<PreparedRule>,
    sources: Sources,
    /// Rule positions by phase, keeping file order inside a phase.
    order: Vec<usize>,
}

/// Compiles an expression the way the reference engines do: on bytes, with
/// a dot that matches a line feed and anchors that match at every line.
fn regex(pattern: &Pattern) -> Result<Regex, EngineError> {
    RegexBuilder::new(&pattern.source)
        .unicode(false)
        .dot_matches_new_line(true)
        .multi_line(true)
        .size_limit(REGEX_SIZE_LIMIT)
        .dfa_size_limit(REGEX_DFA_SIZE_LIMIT)
        .build()
        .map_err(|error| EngineError::InvalidPattern {
            pattern: pattern.source.clone(),
            message: error.to_string(),
        })
}

fn selector(spec: &Selector, response: bool) -> Result<PreparedSelector, EngineError> {
    if spec.variable.is_response() != response && !spec.variable.is_chain() {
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

/// A whole decimal number with an optional sign. A number outside of the
/// 64 bit range saturates, as `strtoll` does, and does not fail: a failure
/// would let a huge value pass every comparison.
fn strict_number(value: &[u8]) -> Option<i64> {
    let (negative, digits) = match value.first()? {
        b'-' => (true, &value[1..]),
        b'+' => (false, &value[1..]),
        _ => (false, value),
    };
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let magnitude = digits.iter().fold(0i64, |acc, b| {
        acc.saturating_mul(10).saturating_add(i64::from(b - b'0'))
    });
    Some(if negative { -magnitude } else { magnitude })
}

/// Compares a value with a fixed number. When the operand comes from a
/// capture, both sides have to be whole numbers, and anything else fails.
fn number(value: &[u8], dynamic: Option<&[u8]>, own: i64, compare: fn(i64, i64) -> bool) -> bool {
    match dynamic {
        None => compare(atoi(value), own),
        Some(operand) => match (strict_number(value), strict_number(operand)) {
            (Some(left), Some(right)) => compare(left, right),
            _ => false,
        },
    }
}

/// True when every percent sign is followed by two hexadecimal digits.
fn valid_url_encoding(value: &[u8]) -> bool {
    let mut at = 0;
    while at < value.len() {
        if value[at] != b'%' {
            at += 1;
            continue;
        }
        let hex = |offset: usize| value.get(at + offset).is_some_and(u8::is_ascii_hexdigit);
        if !(hex(1) && hex(2)) {
            return false;
        }
        at += 3;
    }
    true
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    needle.is_empty() || haystack.windows(needle.len()).any(|w| w == needle)
}

impl Test {
    /// `dynamic` replaces the text operand when the link reads it from a header.
    fn matches(&self, value: &[u8], dynamic: Option<&[u8]>) -> bool {
        let op = match self {
            Self::Rx(regex) => return regex.is_match(value),
            Self::Pm(phrases) => return phrases.is_match(value),
            Self::Plain(op) => op,
        };
        let text = |own: &String| -> Vec<u8> { dynamic.unwrap_or(own.as_bytes()).to_vec() };
        match op {
            Operator::Streq(operand) => value == text(operand),
            Operator::Contains(operand) => contains(value, &text(operand)),
            Operator::BeginsWith(operand) => value.starts_with(&text(operand)),
            Operator::EndsWith(operand) => value.ends_with(&text(operand)),
            Operator::Within(operand) => contains(&text(operand), value),
            Operator::Eq(operand) => number(value, dynamic, *operand, |a, b| a == b),
            Operator::Gt(operand) => number(value, dynamic, *operand, |a, b| a > b),
            Operator::Ge(operand) => number(value, dynamic, *operand, |a, b| a >= b),
            Operator::Lt(operand) => number(value, dynamic, *operand, |a, b| a < b),
            Operator::Le(operand) => number(value, dynamic, *operand, |a, b| a <= b),
            Operator::ValidateByteRange(ranges) => value
                .iter()
                .any(|b| !ranges.iter().any(|(low, high)| (low..=high).contains(&b))),
            Operator::ValidateUtf8Encoding => std::str::from_utf8(value).is_err(),
            Operator::UnconditionalMatch => true,
            Operator::ValidateUrlEncoding => !value.is_empty() && !valid_url_encoding(value),
            Operator::DetectSqli => crate::sqli::detect(value).is_some(),
            Operator::DetectXss => crate::xss::is_xss_with(value, crate::xss::Names::Exact),
            Operator::Rx(_) | Operator::Pm(_) => false,
        }
    }
}

impl PreparedLink {
    /// Returns the transformed value that satisfied the operator. The value
    /// is only filled in when the next link reads it.
    ///
    /// `cache` holds transformed forms of values that live as long as the
    /// transaction. Many rules share a transformation list, so each form
    /// is computed once per message.
    fn hit(&self, value: &[u8], dynamic: Option<&[u8]>, cache: Option<&Cache>) -> Option<Vec<u8>> {
        let test = |v: &[u8]| self.test.matches(v, dynamic) != self.negated;
        let keep = |v: &[u8]| if self.collect { v.to_vec() } else { Vec::new() };
        if self.multi_match {
            if test(value) {
                return Some(keep(value));
            }
            let mut current = value.to_vec();
            for transform in &self.transforms {
                let next = transform.apply(&current);
                if next != current && test(&next) {
                    return Some(keep(&next));
                }
                current = next;
            }
            return None;
        }
        // Ordinary values pass through most transformations unchanged.
        if self.transforms.iter().all(|t| t.keeps(value)) {
            return test(value).then(|| keep(value));
        }
        let apply = || Rc::new(transformed(&self.transforms, value));
        let transformed = match cache {
            Some(cache) => {
                let key = (value.as_ptr() as usize, value.len(), self.pipeline);
                let known = cache.values.borrow().get(&key).cloned();
                known.unwrap_or_else(|| {
                    let fresh = apply();
                    cache.values.borrow_mut().insert(key, fresh.clone());
                    fresh
                })
            }
            None => apply(),
        };
        test(&transformed).then(|| keep(&transformed))
    }

    /// Builds a value from the pieces and the capture groups of the match.
    fn build(&self, pieces: &[Piece], transformed: &[u8]) -> Vec<u8> {
        // Only a group needs the expression to run again.
        let wanted = pieces.iter().any(|piece| matches!(piece, Piece::Group(_)));
        let captures = match &self.test {
            Test::Rx(regex) if wanted => regex.captures(transformed),
            _ => None,
        };
        let mut out = Vec::new();
        for piece in pieces {
            match piece {
                Piece::Text(text) => out.extend_from_slice(text.as_bytes()),
                Piece::Group(index) => {
                    let group = captures.as_ref().and_then(|c| c.get(usize::from(*index)));
                    out.extend_from_slice(group.map_or(&[], |m| m.as_bytes()));
                }
                Piece::Value => out.extend_from_slice(transformed),
            }
        }
        out
    }

    /// The values of one selector that are not known to be clean.
    fn base(&self, tx: &Transaction, at: usize, cache: &Cache) -> Rc<Base> {
        let source = self.sources[at];
        if let Some(known) = cache.bases.borrow().get(&source) {
            return known.clone();
        }
        let selector = &self.include[at];
        let clean = cache.sources.clean[source]
            .as_ref()
            .and_then(|clean| clean.values.read().ok());
        let mut base = Base::default();
        let mut bytes = Vec::new();
        tx.any(selector.variable, |name, value| {
            let excluded = self
                .exclude
                .iter()
                .any(|e| e.variable == selector.variable && e.selects(name));
            if excluded || !selector.selects(name) {
                return false;
            }
            if clean.as_ref().is_some_and(|set| set.0.contains(value)) {
                return false;
            }
            let summary = transform::Summary::of(value);
            base.all = base.all.union(summary);
            base.summaries.push(summary);
            base.spans.push((bytes.len(), bytes.len() + value.len()));
            bytes.extend_from_slice(value);
            bytes.push(b'\n');
            false
        });
        drop(clean);
        base.text = Rc::new(Text::new(bytes));
        let base = Rc::new(base);
        cache.bases.borrow_mut().insert(source, base.clone());
        base
    }

    /// Every remaining value of one selector in a transformed form, one per
    /// line.
    ///
    /// An expression or phrase that matches one value also matches this
    /// text at the same place, because anchors match at every line. So no
    /// match here means no match in any value, and one pass replaces one
    /// call per value. A match here proves nothing and the values are then
    /// tested one by one. Rules that share a selector and a transformation
    /// list share the text.
    fn lines(&self, base: &Base, at: usize, cache: &Cache, stage: (usize, usize)) -> Rc<Text> {
        let source = self.sources[at];
        if let Some(known) = cache.lines.borrow().get(&(source, stage.0)) {
            return known.clone();
        }
        // When no value has a byte that these transformations act on, the
        // untransformed text is the answer and nothing is copied.
        let untouched = |length: usize| {
            self.transforms[..length]
                .iter()
                .all(|t| t.keeps_classes(base.all))
        };
        if untouched(stage.1) {
            let mut lines = cache.lines.borrow_mut();
            for (pipeline, length) in &self.stages {
                if untouched(*length) {
                    lines.insert((source, *pipeline), base.text.clone());
                }
            }
            return base.text.clone();
        }
        // One pass fills every stage of this link, each from the one before.
        let mut texts = vec![Vec::new(); self.stages.len()];
        for (value, summary) in base.values().zip(&base.summaries) {
            let mut summary = *summary;
            let mut current = std::borrow::Cow::Borrowed(value);
            let mut done = 0;
            for (text, (_, length)) in texts.iter_mut().zip(&self.stages) {
                for transform in &self.transforms[done..*length] {
                    if !transform.keeps_with(summary, &current) {
                        current = transform.apply(&current).into();
                        summary = transform::Summary::of(&current);
                    }
                }
                done = *length;
                text.extend_from_slice(&current);
                text.push(b'\n');
            }
        }
        let mut wanted = None;
        for (bytes, (pipeline, _)) in texts.into_iter().zip(&self.stages) {
            let text = Rc::new(Text::new(bytes));
            if *pipeline == stage.0 {
                wanted = Some(text.clone());
            }
            cache.lines.borrow_mut().insert((source, *pipeline), text);
        }
        wanted.unwrap_or_default()
    }

    /// True when a value of one selector may match at one stage.
    fn screened(&self, base: &Base, at: usize, cache: &Cache, stage: (usize, usize)) -> bool {
        let text = self.lines(base, at, cache, stage);
        // Without any byte that a match needs there is nothing to scan.
        let possible = self
            .required
            .is_none_or(|required| required.iter().zip(text.present).any(|(r, p)| r & p != 0));
        if !possible {
            return false;
        }
        if !self.whole_values {
            return self.test.matches(&text.bytes, None);
        }
        // This operator reads a value as a whole, so each one is tested.
        let transforms = &self.transforms[..stage.1];
        base.values().any(|value| {
            if transforms.iter().all(|t| t.keeps(value)) {
                self.test.matches(value, None)
            } else {
                self.test.matches(&transformed(transforms, value), None)
            }
        })
    }

    /// Returns what this link hands on, or `None` when it does not match.
    fn run(
        &self,
        tx: &Transaction,
        previous: &Carry,
        forced: bool,
        cache: &Cache,
    ) -> Option<Carry> {
        let removed: Vec<Variable> = self
            .removals
            .iter()
            .filter(|(_, when)| chain(when, tx, forced, cache))
            .map(|(variable, _)| *variable)
            .collect();
        let read = |variable: Variable, wanted: &[u8]| {
            let mut found = self.operand_prefix.clone();
            tx.any(variable, |name, value| {
                let hit = name.eq_ignore_ascii_case(wanted);
                if hit {
                    found.extend_from_slice(value);
                }
                hit
            });
            found
        };
        let dynamic = match (&self.operand_header, &self.operand_arg) {
            (Some(wanted), _) => Some(read(Variable::RequestHeaders, wanted)),
            (None, Some(wanted)) => Some(read(Variable::Args, wanted)),
            (None, None) => None,
        };
        let dynamic = dynamic.as_deref();
        // The operand of a link that reads values from the previous one
        // changes with the value.
        let operand = Cell::new(dynamic);
        // A forced raw body is not among the values the screen reads.
        let body_forced = forced
            && tx.hidden_body().is_some()
            && self
                .include
                .iter()
                .any(|s| s.variable == Variable::RequestBody);
        // One bit per selector that the screen could not rule out.
        let screened = self.screen && !body_forced && self.include.len() <= 64;
        let mut possible = 0u64;
        if screened {
            for at in 0..self.include.len() {
                if removed.contains(&self.include[at].variable) {
                    continue;
                }
                let base = self.base(tx, at, cache);
                // A multi match link is tested at every stage of its transformations.
                if self
                    .stages
                    .iter()
                    .any(|stage| self.screened(&base, at, cache, *stage))
                {
                    possible |= 1 << at;
                } else if self.first {
                    cache.passed.borrow_mut()[self.sources[at]] += 1;
                }
            }
            if possible == 0 {
                return None;
            }
        }
        let mut carry = Carry::default();
        let mut any = false;
        for (at, selector) in self.include.iter().enumerate() {
            if removed.contains(&selector.variable) {
                continue;
            }
            // The screen already showed that this selector has no match.
            if screened && possible & (1 << at) == 0 {
                continue;
            }
            let mut found = false;
            let mut count = 0usize;
            // Values handed on by the previous link do not outlive it.
            let stable = !selector.variable.is_chain();
            let mut visit = |name: &[u8], value: &[u8]| {
                let excluded = self
                    .exclude
                    .iter()
                    .any(|e| e.variable == selector.variable && e.selects(name));
                if excluded || !selector.selects(name) {
                    return false;
                }
                count += 1;
                if selector.count {
                    return false;
                }
                let Some(transformed) = self.hit(value, operand.get(), stable.then_some(cache))
                else {
                    return false;
                };
                any = true;
                found = true;
                if self.collect {
                    match self.gather {
                        Gather::Each => {
                            if !self.derive.is_empty() {
                                carry.derived.push(self.build(&self.derive, &transformed));
                            }
                            if !self.derive_operand.is_empty() {
                                let text = self.build(&self.derive_operand, &transformed);
                                carry.operands.push(text);
                            }
                        }
                        Gather::Keyed => {
                            carry.keyed(name, self.build(&self.derive, &transformed));
                        }
                        Gather::Count => carry.count(name),
                    }
                    // The next link sees the value in the form that matched.
                    carry.matched.push(transformed);
                }
                !self.collect
            };
            match selector.variable {
                Variable::MatchedVars => previous.matched.iter().any(|v| visit(b"", v)),
                // `MATCHED_VAR` is the last match in the reference, and a rule that
                // reads it would miss an attack in an earlier match: every one is tested.
                Variable::MatchedVar => previous.matched.iter().any(|v| visit(b"", v)),
                Variable::Derived => previous.derived.iter().enumerate().any(|(at, v)| {
                    if self.operand_derived {
                        let text = previous.operands.get(at).map_or(&[][..], Vec::as_slice);
                        operand.set(Some(text));
                    }
                    visit(b"", v)
                }),
                Variable::RequestBody if forced && tx.hidden_body().is_some() => {
                    tx.hidden_body().is_some_and(|raw| visit(b"", raw))
                }
                other => tx.any(other, &mut visit),
            };
            // The screen was in doubt and a look at every value settles it.
            if screened {
                if found {
                    cache.suspect.borrow_mut()[self.sources[at]] = true;
                } else if self.first {
                    cache.passed.borrow_mut()[self.sources[at]] += 1;
                }
            }
            if selector.count {
                let text = count.to_string();
                if self.hit(text.as_bytes(), dynamic, None).is_some() {
                    any = true;
                    if self.collect {
                        carry.matched.push(text.into_bytes());
                    }
                }
            }
            if any && !self.collect {
                break;
            }
        }
        carry.settle(self.gather);
        any.then_some(carry)
    }
}

/// True when every link matches, each reading what the one before handed on.
fn chain(links: &[PreparedLink], tx: &Transaction, forced: bool, cache: &Cache) -> bool {
    let mut carry = Carry::default();
    for link in links {
        match link.run(tx, &carry, forced, cache) {
            Some(next) => carry = next,
            None => return false,
        }
    }
    true
}

/// The position of a transformation list among the distinct lists.
fn intern(pipelines: &mut Vec<Vec<Transform>>, transforms: &[Transform]) -> usize {
    pipelines
        .iter()
        .position(|known| known == transforms)
        .unwrap_or_else(|| {
            pipelines.push(transforms.to_vec());
            pipelines.len() - 1
        })
}

/// The bytes of which a matching value has at least one, when that is known.
///
/// For an expression the importer supplies the fact. For a phrase list it
/// follows from the phrases. Letters are left out because phrases match
/// without regard to case.
fn required(link: &Link) -> Option<[u64; 4]> {
    let mut mask = [0u64; 4];
    let mut add = |byte: u8| {
        let (word, bits) = bit(byte);
        mask[word] |= bits;
    };
    match &link.operator {
        Operator::Rx(_) if !link.required.is_empty() => link.required.iter().for_each(|b| add(*b)),
        // The tokenizer only reports a tag, a comment, a doctype or an
        // attribute with a value. The first three need `<`, the last `=`.
        Operator::DetectXss => crate::xss::REQUIRED.iter().for_each(|b| add(*b)),
        Operator::Pm(phrases) => {
            // Pick the rarest kind of byte that every phrase has.
            let kinds: [fn(&u8) -> bool; 2] = [
                |b| !b.is_ascii_alphanumeric() && !b" ._-,@:/".contains(b),
                |b| !b.is_ascii_alphabetic(),
            ];
            let kind = kinds
                .iter()
                .find(|kind| phrases.iter().all(|p| p.bytes().any(|b| kind(&b))))?;
            (0..=255u8).filter(kind).for_each(add);
        }
        _ => return None,
    }
    Some(mask)
}

/// True when one pass over all values of the link can rule a match out.
///
/// That needs a plain positive expression or phrase list over message
/// values, and an expression whose anchors all work per line.
fn screens(link: &Link) -> bool {
    let per_line = match &link.operator {
        // Never scanned as one text. Each remaining value is tested whole.
        Operator::DetectXss | Operator::DetectSqli => true,
        Operator::Pm(phrases) => phrases.iter().all(|p| !p.contains('\n')),
        Operator::Rx(pattern) => {
            let source = &pattern.source;
            !["\\A", "\\z", "\\Z", "(?-", "(?s-", "(?i-"]
                .iter()
                .any(|absolute| source.contains(absolute))
        }
        _ => false,
    };
    per_line
        && !link.negated
        && link.operand_header.is_none()
        && link.flow.operand_arg.is_none()
        && !link.flow.operand_derived
        && link
            .include
            .iter()
            .all(|s| !s.count && !s.variable.is_chain())
}

/// Conditions nest through removals. Real rule sets use one level.
const MAX_NESTING: u8 = 4;

fn prepare_links(
    links: &[Link],
    response: bool,
    depth: u8,
    pipelines: &mut Vec<Vec<Transform>>,
    targets: &mut Vec<(Selector, Vec<Selector>)>,
) -> Result<Vec<PreparedLink>, EngineError> {
    if links.is_empty() {
        return Err(EngineError::Rejected("CRS rule without a condition"));
    }
    if depth > MAX_NESTING {
        return Err(EngineError::Rejected("CRS condition nesting"));
    }
    let chained = |link: &Link, variable| link.include.iter().any(|s| s.variable == variable);
    let mut out = Vec::with_capacity(links.len());
    for (index, link) in links.iter().enumerate() {
        if link.include.is_empty() {
            return Err(EngineError::Rejected("CRS condition without a target"));
        }
        let previous = index.checked_sub(1).map(|at| &links[at]);
        let reads_matches =
            chained(link, Variable::MatchedVars) || chained(link, Variable::MatchedVar);
        let reads_derived = chained(link, Variable::Derived);
        if (reads_matches || reads_derived) && previous.is_none() {
            return Err(EngineError::Rejected(
                "CRS chain value in a first condition",
            ));
        }
        if reads_derived
            && previous.is_some_and(|p| p.derive.is_empty() && p.flow.gather != Gather::Count)
        {
            return Err(EngineError::Rejected("CRS derived value without a source"));
        }
        let rx = matches!(link.operator, Operator::Rx(_)) && !link.negated;
        let groups = link
            .derive
            .iter()
            .chain(&link.flow.derive_operand)
            .any(|p| matches!(p, Piece::Group(_)));
        if groups && !rx {
            return Err(EngineError::Rejected(
                "CRS derived value without an expression",
            ));
        }
        let text = matches!(
            link.operator,
            Operator::Streq(_)
                | Operator::Contains(_)
                | Operator::BeginsWith(_)
                | Operator::EndsWith(_)
                | Operator::Within(_)
        );
        let numeric = matches!(
            link.operator,
            Operator::Eq(_) | Operator::Gt(_) | Operator::Ge(_) | Operator::Lt(_) | Operator::Le(_)
        );
        let flow = &link.flow;
        let named =
            usize::from(link.operand_header.is_some()) + usize::from(flow.operand_arg.is_some());
        if named > 1 || (named == 1 && (!text || flow.operand_derived)) {
            return Err(EngineError::Rejected(
                "CRS header or argument operand on a non-text operator",
            ));
        }
        if !flow.operand_prefix.is_empty() && named == 0 {
            return Err(EngineError::Rejected("CRS operand prefix without a source"));
        }
        if flow.operand_derived {
            let source = previous.is_some_and(|p| {
                !p.flow.derive_operand.is_empty()
                    && matches!(p.operator, Operator::Rx(_))
                    && !p.negated
                    && p.flow.gather == Gather::Each
            });
            if !source || !reads_derived || !(text || numeric) {
                return Err(EngineError::Rejected(
                    "CRS derived operand without a source",
                ));
            }
        }
        if flow.gather != Gather::Each {
            let single = link.include.len() == 1 && !link.include[0].count;
            let wanted = !link.derive.is_empty() == (flow.gather == Gather::Keyed);
            if !single
                || !wanted
                || !flow.derive_operand.is_empty()
                || links
                    .get(index + 1)
                    .is_none_or(|next| !chained(next, Variable::Derived))
            {
                return Err(EngineError::Rejected("CRS values gathered by name"));
            }
        }
        let collect = links.get(index + 1).is_some_and(|next| {
            chained(next, Variable::MatchedVars)
                || chained(next, Variable::MatchedVar)
                || chained(next, Variable::Derived)
        });
        let side = |list: &[Selector]| {
            list.iter()
                .map(|s| selector(s, response))
                .collect::<Result<Vec<_>, _>>()
        };
        let test = match &link.operator {
            Operator::Rx(pattern) => Test::Rx(regex(pattern)?),
            Operator::Pm(phrases) => Test::Pm(
                AhoCorasick::builder()
                    // The dense form trades memory for the fastest scan.
                    .kind(Some(aho_corasick::AhoCorasickKind::DFA))
                    .ascii_case_insensitive(true)
                    .build(phrases)
                    .map_err(|_| EngineError::Rejected("CRS phrase list"))?,
            ),
            other => Test::Plain(other.clone()),
        };
        let mut removals = Vec::with_capacity(link.removals.len());
        for removal in &link.removals {
            let when = prepare_links(&removal.when, response, depth + 1, pipelines, targets)?;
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
            derive: link.derive.clone(),
            operand_header: link.operand_header.as_ref().map(|n| n.as_bytes().to_vec()),
            operand_prefix: link.flow.operand_prefix.as_bytes().to_vec(),
            operand_arg: link
                .flow
                .operand_arg
                .as_ref()
                .map(|n| n.as_bytes().to_vec()),
            operand_derived: link.flow.operand_derived,
            derive_operand: link.flow.derive_operand.clone(),
            gather: link.flow.gather,
            collect,
            screen: screens(link),
            required: required(link),
            whole_values: matches!(link.operator, Operator::DetectXss | Operator::DetectSqli),
            first: index == 0 && depth == 0,
            sources: link
                .include
                .iter()
                .map(|selector| {
                    let excluded: Vec<Selector> = link
                        .exclude
                        .iter()
                        .filter(|e| e.variable == selector.variable)
                        .cloned()
                        .collect();
                    let wanted = (selector.clone(), excluded);
                    targets
                        .iter()
                        .position(|known| *known == wanted)
                        .unwrap_or_else(|| {
                            targets.push(wanted);
                            targets.len() - 1
                        })
                })
                .collect(),
            pipeline: intern(pipelines, &link.transforms),
            stages: if link.multi_match {
                (0..=link.transforms.len())
                    .map(|length| (intern(pipelines, &link.transforms[..length]), length))
                    .collect()
            } else {
                vec![(intern(pipelines, &link.transforms), link.transforms.len())]
            },
        });
    }
    Ok(out)
}

impl Program {
    pub fn prepare(self) -> Result<Prepared, EngineError> {
        let mut seen = HashSet::new();
        let mut pipelines = Vec::new();
        let mut targets = Vec::new();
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
            if !(1..=MAX_LEVEL).contains(&rule.level) {
                return Err(EngineError::Rejected("CRS rule paranoia level"));
            }
            let mut unless = Vec::with_capacity(rule.unless.len());
            for condition in &rule.unless {
                unless.push(prepare_links(
                    condition,
                    response,
                    1,
                    &mut pipelines,
                    &mut targets,
                )?);
            }
            rules.push(PreparedRule {
                response,
                links: prepare_links(&rule.links, response, 0, &mut pipelines, &mut targets)?,
                unless,
            });
        }
        // A selector's clean values can be learned when every screened
        // condition that reads it runs for every message.
        fn walk(links: &[PreparedLink], visit: &mut impl FnMut(&PreparedLink)) {
            for link in links {
                visit(link);
                for (_, when) in &link.removals {
                    walk(when, visit);
                }
            }
        }
        let mut expected = vec![0u32; targets.len()];
        let mut learnable = vec![true; targets.len()];
        let mut visit = |link: &PreparedLink| {
            for &source in link.sources.iter().filter(|_| link.screen) {
                if link.first {
                    expected[source] += 1;
                } else {
                    learnable[source] = false;
                }
            }
        };
        for rule in &rules {
            walk(&rule.links, &mut visit);
            for condition in &rule.unless {
                walk(condition, &mut visit);
            }
        }
        let learned = |(ok, count): (&bool, &u32)| *ok && *count > 0;
        let sets = learnable
            .iter()
            .zip(&expected)
            .filter(|&p| learned(p))
            .count();
        let limit = (CLEAN_TOTAL_LIMIT / sets.max(1)).min(CLEAN_BYTES_LIMIT);
        let clean = learnable
            .iter()
            .zip(&expected)
            .map(|pair| {
                learned(pair).then(|| Clean {
                    values: RwLock::default(),
                    limit,
                })
            })
            .collect();
        let sources = Sources { clean, expected };
        let mut order: Vec<usize> = (0..rules.len()).collect();
        order.sort_by_key(|&at| self.rules[at].phase);
        Ok(Prepared {
            program: self,
            rules,
            sources,
            order,
        })
    }
}

impl Prepared {
    /// Scores the rules of the transaction's direction.
    ///
    /// Rules run by phase, then in program order. An empty collection never
    /// matches, including for a negated operator.
    /// The result says nothing about parts the transaction marks incomplete.
    pub fn evaluate(&self, tx: &Transaction) -> Score {
        self.evaluate_at(tx, Levels::ALL)
    }

    /// As [`Self::evaluate`], at the levels of a route. A rule above the
    /// detection level is not evaluated, so it costs no matching.
    pub fn evaluate_at(&self, tx: &Transaction, at: Levels) -> Score {
        let threshold = if tx.is_response() {
            self.program.outbound
        } else {
            self.program.inbound
        };
        let mut levels = [0u32; MAX_LEVEL as usize];
        let mut matched = Vec::new();
        let mut forced = false;
        let count = self.sources.expected.len();
        let cache = Cache {
            sources: &self.sources,
            passed: RefCell::new(vec![0; count]),
            suspect: RefCell::new(vec![false; count]),
            values: RefCell::default(),
            lines: RefCell::default(),
            bases: RefCell::default(),
        };
        for &index in &self.order {
            let (rule, prepared) = (&self.program.rules[index], &self.rules[index]);
            // `prepare` refused a level outside 1 to `MAX_LEVEL`.
            let Some(score) = levels.get_mut(usize::from(rule.level.wrapping_sub(1))) else {
                continue;
            };
            if rule.level <= at.detection
                && prepared.response == tx.is_response()
                && chain(&prepared.links, tx, forced, &cache)
                && !prepared.unless.iter().any(|c| chain(c, tx, forced, &cache))
            {
                *score = score.saturating_add(rule.points.get());
                matched.push(rule.id);
                forced |= rule.forces_request_body;
            }
        }
        // Values of a selector are clean when every screened condition on
        // it ran in this message and none could match.
        let (passed, suspect) = (cache.passed.borrow(), cache.suspect.borrow());
        for (&source, base) in cache.bases.borrow().iter() {
            if let Some(clean) = &self.sources.clean[source]
                && !suspect[source]
                && passed[source] == self.sources.expected[source]
                && !base.spans.is_empty()
            {
                clean.learn(base.values());
            }
        }
        let sum = |scores: &[u32]| scores.iter().fold(0u32, |all, s| all.saturating_add(*s));
        let counted = levels.len().min(usize::from(at.blocking));
        Score {
            points: sum(&levels),
            blocked: sum(&levels[..counted]) >= threshold.get(),
            levels,
            matched,
        }
    }

    /// How many values are remembered as clean, over all selectors.
    pub fn clean_values(&self) -> usize {
        let held = |clean: &Clean| clean.values.read().map_or(0, |guard| guard.0.len());
        self.sources.clean.iter().flatten().map(held).sum()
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
            derive: vec![],
            operand_header: None,
            required: vec![],
            flow: Flow::default(),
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
            forces_request_body: false,
            points: n(5),
            level: 1,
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
    fn later_links_read_what_earlier_links_matched() {
        // Only values that matched the first link reach the second.
        let mut first = link(vec![sel(Variable::ArgsGet)], rx("^(?:eval|exec)"));
        first.transforms = vec![Transform::Lowercase];
        let second = link(
            vec![sel(Variable::MatchedVars)],
            Operator::Pm(vec!["(".into()]),
        );
        // The media type without parameters, wrapped the way the list is.
        let mut media = link(
            vec![named(Variable::RequestHeaders, "content-type")],
            rx(r"^[^;\s]+"),
        );
        media.derive = vec![
            Piece::Text("|".into()),
            Piece::Group(0),
            Piece::Text("|".into()),
        ];
        let mut allowed = link(
            vec![sel(Variable::Derived)],
            Operator::Within("|text/plain| |application/json|".into()),
        );
        allowed.negated = true;
        allowed.transforms = vec![Transform::Lowercase];
        // The host inside a referrer has to end with the request host.
        let mut referrer = link(
            vec![named(Variable::RequestHeaders, "referer")],
            rx("^https?://(.*?)/"),
        );
        referrer.derive = vec![Piece::Group(1)];
        let mut foreign = link(
            vec![sel(Variable::Derived)],
            Operator::EndsWith(String::new()),
        );
        foreign.negated = true;
        foreign.operand_header = Some("Host".into());
        let engine = program(vec![
            rule(1, vec![first, second]),
            rule(2, vec![media, allowed]),
            rule(3, vec![referrer, foreign]),
        ]);
        assert_eq!(ids(&engine, &request("/?a=EVAL(1)&b=x", &[], None)), [1]);
        // The second link reads the lowercased form, so its own case matters.
        let upper = link(
            vec![sel(Variable::MatchedVars)],
            Operator::Contains("EVAL".into()),
        );
        let lower = link(
            vec![sel(Variable::MatchedVars)],
            Operator::Contains("eval".into()),
        );
        let head = || {
            let mut head = link(vec![sel(Variable::ArgsGet)], rx("^eval"));
            head.transforms = vec![Transform::Lowercase];
            head
        };
        let cased = program(vec![
            rule(7, vec![head(), upper]),
            rule(8, vec![head(), lower]),
        ]);
        assert_eq!(ids(&cased, &request("/?a=EVAL", &[], None)), [8]);
        assert!(ids(&engine, &request("/?a=eval&b=(", &[], None)).is_empty());
        let media = |value| [("Content-Type", value)];
        assert!(
            ids(
                &engine,
                &request("/", &media("Text/Plain; charset=x"), None)
            )
            .is_empty()
        );
        assert_eq!(ids(&engine, &request("/", &media("text/html"), None)), [2]);
        // A value that is only part of an allowed entry is still outside the list.
        assert_eq!(ids(&engine, &request("/", &media("text"), None)), [2]);
        let from = |referer, host| [("Referer", referer), ("Host", host)];
        assert!(
            ids(
                &engine,
                &request("/", &from("https://a.example.com/x", "example.com"), None)
            )
            .is_empty()
        );
        assert_eq!(
            ids(
                &engine,
                &request("/", &from("https://other.test/x", "example.com"), None)
            ),
            [3]
        );
    }

    #[test]
    fn a_forcing_rule_exposes_a_parsed_body_to_later_phases() {
        let body = || {
            link(
                vec![sel(Variable::RequestBody)],
                Operator::Contains("secret".into()),
            )
        };
        let mut reader = rule(1, vec![body()]);
        reader.phase = 2;
        let mut forcing = rule(
            2,
            vec![link(
                vec![sel(Variable::RequestMethod)],
                Operator::Streq("GET".into()),
            )],
        );
        forcing.phase = 1;
        forcing.forces_request_body = true;
        let json = [("Content-Type", "application/json")];
        let tx = request("/", &json, Some(r#"{"k":"secret"}"#));
        // The same holds for an expression, which is screened first.
        let scanned = || {
            let mut on_body = rule(
                3,
                vec![link(vec![sel(Variable::RequestBody)], rx("secret"))],
            );
            on_body.phase = 2;
            on_body
        };
        let mut forcing_first = rule(
            4,
            vec![link(
                vec![sel(Variable::RequestMethod)],
                Operator::Streq("GET".into()),
            )],
        );
        forcing_first.phase = 1;
        forcing_first.forces_request_body = true;
        assert!(ids(&program(vec![scanned()]), &tx).is_empty());
        assert_eq!(ids(&program(vec![scanned(), forcing_first]), &tx), [4, 3]);
        // Without the forcing rule a parsed body has no raw form.
        assert!(ids(&program(vec![rule(1, vec![body()])]), &tx).is_empty());
        // The phase 1 rule runs first even though it is listed second.
        assert_eq!(ids(&program(vec![reader, forcing]), &tx), [2, 1]);
    }

    #[test]
    fn tokenizer_operators() {
        let engine = program(vec![
            rule(
                1,
                vec![link(vec![sel(Variable::ArgsGet)], Operator::DetectSqli)],
            ),
            rule(
                2,
                vec![link(vec![sel(Variable::ArgsGet)], Operator::DetectXss)],
            ),
        ]);
        assert_eq!(ids(&engine, &request("/?q=1'+OR+'1'='1", &[], None)), [1]);
        assert_eq!(
            ids(
                &engine,
                &request("/?q=%3Cscript%3Ealert(1)%3C/script%3E", &[], None)
            ),
            [2]
        );
        assert!(ids(&engine, &request("/?q=a+plain+sentence", &[], None)).is_empty());
        // A namespace declaration is not an attack by itself, as in the reference engine.
        let namespace = "/?q=%3Cx:meta+xmlns:x=%22adobe:ns:meta/%22%3E";
        assert!(ids(&engine, &request(namespace, &[], None)).is_empty());
        assert_eq!(
            ids(&engine, &request("/?q=%3Ca+onclick=x%3E", &[], None)),
            [2]
        );
    }

    #[test]
    fn matched_var_tests_every_matched_value() {
        let first = link(vec![sel(Variable::ArgsGet)], rx("^a"));
        let second = link(
            vec![sel(Variable::MatchedVar)],
            Operator::Pm(vec!["(".into()]),
        );
        let engine = program(vec![rule(1, vec![first, second])]);
        let hit = |query: &str| ids(&engine, &request(&format!("/?{query}"), &[], None));
        assert_eq!(hit("x=a(&y=a1"), [1]);
        assert_eq!(hit("x=a1&y=a("), [1]);
        assert!(hit("x=a1&y=a2&z=(").is_empty());
    }

    #[test]
    fn a_number_beyond_64_bits_saturates() {
        assert_eq!(strict_number(b"9223372036854775807"), Some(i64::MAX));
        assert_eq!(strict_number(b"99999999999999999999999"), Some(i64::MAX));
        assert_eq!(strict_number(b"-99999999999999999999999"), Some(-i64::MAX));
        assert_eq!(strict_number(b"+7"), Some(7));
        for bad in [&b""[..], b"-", b"+", b"1 ", b"0x1", b"1e3", b"\xff"] {
            assert_eq!(strict_number(bad), None, "{bad:?}");
        }
        let greater = |value: &[u8], operand: &[u8]| number(value, Some(operand), 0, |a, b| a > b);
        assert!(greater(b"99999999999999999999999", b"5"));
        assert!(!greater(b"5", b"99999999999999999999999"));
        assert!(greater(b"5", b"-99999999999999999999999"));
    }

    #[test]
    fn a_screen_over_all_values_never_hides_a_match() {
        // Many values, one of which matches only as a whole value.
        let query: String = (0..300).map(|i| format!("k{i}=plain{i}&")).collect();
        let anchored = rule(1, vec![link(vec![sel(Variable::ArgsGet)], rx("^evil$"))]);
        let mut lowered = link(
            vec![sel(Variable::ArgsGet), sel(Variable::ArgsGetNames)],
            rx("^bad"),
        );
        lowered.transforms = vec![Transform::Lowercase];
        let phrase = link(
            vec![sel(Variable::ArgsGet)],
            Operator::Pm(vec!["needle".into()]),
        );
        let absolute = rule(4, vec![link(vec![sel(Variable::ArgsGet)], rx(r"\Aonly"))]);
        let engine = program(vec![
            anchored,
            rule(2, vec![lowered]),
            rule(3, vec![phrase]),
            absolute,
        ]);
        let hit = |tail: &str| ids(&engine, &request(&format!("/?{query}{tail}"), &[], None));
        assert!(hit("z=fine").is_empty());
        assert_eq!(hit("z=evil"), [1]);
        // A value that only contains the word does not match the anchored rule.
        assert!(hit("z=notevil").is_empty());
        assert_eq!(hit("BADname=1"), [2]);
        assert_eq!(hit("z=a+NEEDLE+b"), [3]);
        assert_eq!(hit("z=only"), [4]);
        // Two values next to each other do not form a match together.
        assert!(hit("a=ev&b=il").is_empty());

        // A required byte fact skips the scan and never hides a match.
        let mut hinted = link(vec![sel(Variable::ArgsGet)], rx("<b>|^c;$"));
        hinted.required = vec![b'<', b';'];
        let words = link(
            vec![sel(Variable::ArgsGet)],
            Operator::Pm(vec!["a(b".into(), "x$".into()]),
        );
        let engine = program(vec![rule(6, vec![hinted]), rule(7, vec![words])]);
        let hit = |tail: &str| ids(&engine, &request(&format!("/?{query}{tail}"), &[], None));
        assert!(hit("z=plain").is_empty());
        assert_eq!(hit("z=%3Cb%3E"), [6]);
        assert_eq!(hit("z=c;"), [6]);
        assert!(hit("z=c;d").is_empty());
        assert_eq!(hit("z=A(B"), [7]);

        // A multi match link is screened at every stage.
        let mut staged = link(vec![sel(Variable::ArgsGet)], rx("^(?:A%20B|a b)$"));
        staged.transforms = vec![Transform::UrlDecodeUni, Transform::Lowercase];
        staged.multi_match = true;
        let engine = program(vec![rule(5, vec![staged])]);
        let hit = |tail: &str| ids(&engine, &request(&format!("/?{query}{tail}"), &[], None));
        assert_eq!(hit("z=A%2520B"), [5]);
        assert_eq!(hit("z=A+B"), [5]);
        assert!(hit("z=A+C").is_empty());
    }

    #[test]
    fn clean_values_are_learned_and_never_hide_a_match() {
        let args = || {
            rule(
                1,
                vec![link(vec![sel(Variable::ArgsGet)], rx("(?i)<script"))],
            )
        };
        let sqli = || {
            rule(
                2,
                vec![link(vec![sel(Variable::ArgsGet)], Operator::DetectSqli)],
            )
        };
        let header = || {
            let on_header = link(
                vec![named(Variable::RequestHeaders, "x-note")],
                rx("^plain$"),
            );
            rule(3, vec![on_header])
        };
        let engine = program(vec![args(), sqli(), header()]);
        assert_eq!(engine.clean_values(), 0);
        // A clean message teaches its values, per selector.
        assert!(
            ids(
                &engine,
                &request("/?a=plain&b=other", &[("X-Note", "fine")], None)
            )
            .is_empty()
        );
        assert_eq!(engine.clean_values(), 3);
        assert!(
            ids(
                &engine,
                &request("/?a=plain&b=other", &[("X-Note", "fine")], None)
            )
            .is_empty()
        );
        assert_eq!(engine.clean_values(), 3);
        // A value that is clean as an argument still matches as a header.
        assert_eq!(
            ids(&engine, &request("/?a=fine", &[("X-Note", "plain")], None)),
            [3]
        );
        // A message with a match teaches nothing about that selector.
        let attack = "/?a=plain&c=%3Cscript%3E&d=new";
        assert_eq!(ids(&engine, &request(attack, &[], None)), [1]);
        assert_eq!(ids(&engine, &request(attack, &[], None)), [1]);
        assert_eq!(
            ids(&engine, &request("/?a=1'+OR+'1'='1&b=other", &[], None)),
            [2]
        );
        assert_eq!(engine.clean_values(), 4);
        // A long value is never remembered.
        let long = format!("/?z={}", "z".repeat(CLEAN_VALUE_LIMIT + 1));
        assert!(ids(&engine, &request(&long, &[], None)).is_empty());
        assert_eq!(engine.clean_values(), 4);
    }

    #[test]
    fn a_selector_read_by_a_later_link_is_not_learned() {
        let first = link(
            vec![sel(Variable::RequestMethod)],
            Operator::Streq("GET".into()),
        );
        let later = link(vec![sel(Variable::ArgsGet)], rx("needle"));
        let engine = program(vec![rule(1, vec![first, later])]);
        assert!(ids(&engine, &request("/?a=hay", &[], None)).is_empty());
        assert_eq!(engine.clean_values(), 0);
        assert_eq!(ids(&engine, &request("/?a=needle", &[], None)), [1]);
    }

    #[test]
    fn a_long_lived_engine_agrees_with_a_fresh_one_on_every_message() {
        let rules = || {
            let mut lowered = link(
                vec![sel(Variable::ArgsGet), sel(Variable::ArgsGetNames)],
                rx("^evil|<x"),
            );
            lowered.transforms = vec![Transform::UrlDecodeUni, Transform::Lowercase];
            let mut staged = link(
                vec![sel(Variable::ArgsGet)],
                Operator::Pm(vec!["a(b".into()]),
            );
            staged.transforms = vec![Transform::UrlDecodeUni];
            staged.multi_match = true;
            let cookie = link(vec![sel(Variable::RequestCookies)], rx("drop"));
            let chained = vec![
                link(vec![sel(Variable::ArgsGet)], rx("^(?:eval|exec)")),
                link(
                    vec![sel(Variable::MatchedVars)],
                    Operator::Pm(vec!["(".into()]),
                ),
            ];
            vec![
                rule(1, vec![lowered]),
                rule(2, vec![staged]),
                rule(3, vec![cookie]),
                rule(4, chained),
                rule(
                    5,
                    vec![link(vec![sel(Variable::ArgsGet)], Operator::DetectSqli)],
                ),
                rule(
                    6,
                    vec![link(vec![sel(Variable::ArgsGet)], Operator::DetectXss)],
                ),
            ]
        };
        let values = [
            "plain",
            "other",
            "EVIL",
            "evil2",
            "%3Cx",
            "a(b",
            "a%2528b",
            "exec(1)",
            "exec",
            "drop",
            "1'+or+'1'='1",
            "x+onerror=1",
            "%3Cscript%3E",
            "note",
            "42",
            "a.b-c",
            "eval",
            "(",
        ];
        let long_lived = program(rules());
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move |limit: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state % limit as u64) as usize
        };
        for _ in 0..600 {
            let query: String = (0..1 + next(5))
                .map(|i| format!("k{}={}&", i + next(3), values[next(values.len())]))
                .collect();
            let cookie = format!("c={}", values[next(values.len())]);
            let message = request(&format!("/?{query}"), &[("Cookie", &cookie)], None);
            assert_eq!(
                ids(&long_lived, &message),
                ids(&program(rules()), &message),
                "{query} {cookie}"
            );
        }
        assert!(long_lived.clean_values() > 0);
    }

    #[test]
    fn anchors_match_at_every_line() {
        let engine = program(vec![rule(
            1,
            vec![link(vec![sel(Variable::ArgsGet)], rx("^b.c$"))],
        )]);
        assert_eq!(ids(&engine, &request("/?x=a%0Ab%0Ac%0Ad", &[], None)), [1]);
        assert!(ids(&engine, &request("/?x=ab%0Ac", &[], None)).is_empty());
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
    fn a_rule_above_the_detection_level_does_not_run() {
        let at = |id: u32, level: u8, word: &str| {
            let mut found = rule(id, vec![link(vec![sel(Variable::Args)], rx(word))]);
            found.level = level;
            found
        };
        let rules = vec![
            at(1, 1, "one"),
            at(2, 2, "two"),
            at(3, 3, "three"),
            at(4, 4, "four"),
        ];
        // Level 1 is not written, and a rule without a level is at level 1.
        let json = serde_json::to_value(&rules).unwrap();
        assert!(json[0].get("level").is_none());
        assert_eq!(json[1]["level"], 2);
        let engine = program(rules);
        let run = |uri: &str, detection: u8, blocking: u8| {
            let levels = Levels {
                detection,
                blocking,
            };
            let score = engine.evaluate_at(&request(uri, &[], None), levels);
            let matched: Vec<u32> = score.matched.iter().map(|id| id.get()).collect();
            (matched, score.levels, score.points, score.blocked)
        };
        let all = "/?a=one+two+three+four";
        assert_eq!(run(all, 1, 1), (vec![1], [5, 0, 0, 0], 5, true));
        assert_eq!(run(all, 2, 1), (vec![1, 2], [5, 5, 0, 0], 10, true));
        assert_eq!(run(all, 4, 4), (vec![1, 2, 3, 4], [5; 4], 20, true));
        // A match above the blocking level is reported and does not block.
        let second = "/?a=two+three";
        assert_eq!(run(second, 1, 1), (vec![], [0; 4], 0, false));
        assert_eq!(run(second, 2, 1), (vec![2], [0, 5, 0, 0], 5, false));
        assert_eq!(run(second, 3, 1), (vec![2, 3], [0, 5, 5, 0], 10, false));
        assert_eq!(run(second, 3, 2), (vec![2, 3], [0, 5, 5, 0], 10, true));
        assert_eq!(run("/?a=three", 3, 2), (vec![3], [0, 0, 5, 0], 5, false));
        // Without levels every rule of the program runs and counts.
        let score = engine.evaluate(&request("/?a=four", &[], None));
        assert_eq!((score.levels, score.blocked), ([0, 0, 0, 5], true));
        for (detection, blocking, valid) in [
            (1, 1, true),
            (4, 4, true),
            (4, 1, true),
            (1, 2, false),
            (0, 0, false),
            (1, 0, false),
            (5, 1, false),
            (u8::MAX, u8::MAX, false),
        ] {
            let levels = Levels {
                detection,
                blocking,
            };
            assert_eq!(levels.valid(), valid, "{levels:?}");
        }
    }

    #[test]
    fn invalid_programs_fail_before_evaluation() {
        let good = || rule(1, vec![link(vec![sel(Variable::Args)], rx("a"))]);
        for level in [0, MAX_LEVEL + 1, u8::MAX] {
            let mut leveled = good();
            leveled.level = level;
            let program = Program {
                inbound: n(5),
                outbound: n(4),
                rules: vec![leveled],
            };
            assert!(program.prepare().is_err(), "level {level}");
        }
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
        let chained = |variable| rule(1, vec![link(vec![sel(variable)], rx("a"))]);
        reject(vec![chained(Variable::MatchedVars)]);
        reject(vec![chained(Variable::Derived)]);
        let reader = link(vec![sel(Variable::Derived)], rx("a"));
        reject(vec![rule(
            1,
            vec![link(vec![sel(Variable::Args)], rx("a")), reader],
        )]);
        let mut pm = link(vec![sel(Variable::Args)], Operator::Pm(vec!["a".into()]));
        pm.derive = vec![Piece::Group(0)];
        reject(vec![rule(1, vec![pm])]);
        let mut numeric = link(vec![sel(Variable::Args)], Operator::Eq(1));
        numeric.operand_header = Some("Host".into());
        reject(vec![rule(1, vec![numeric])]);
    }
}

#[cfg(test)]
mod clean_tests {
    use super::*;

    #[test]
    fn a_set_of_clean_values_stays_within_its_limit() {
        let clean = Clean {
            values: RwLock::default(),
            limit: 4096,
        };
        for round in 0..2000u32 {
            let value = format!("value-{round}");
            clean.learn(std::iter::once(value.as_bytes()));
            let guard = clean.values.read().unwrap();
            assert!(guard.1 <= 4096 + value.len() + CLEAN_VALUE_COST);
            assert!(guard.0.len() * CLEAN_VALUE_COST <= guard.1);
        }
        // A set that another thread holds is left alone and nobody waits.
        let held = clean.values.read().unwrap();
        let before = held.0.len();
        clean.learn(std::iter::once(&b"while-held"[..]));
        assert_eq!(held.0.len(), before);
    }
}
