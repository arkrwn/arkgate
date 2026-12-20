//! Checks a JSON response body before any value is built.
//!
//! Pure: bytes in, a fixed refusal reason out. It never touches Pingora, the
//! filesystem or the network.
use arkgate_engine::ir::{TransformOp, TransformRoute};
use serde_json::{Map, Value};
use std::{collections::HashSet, hash::BuildHasher};

/// The most a body or a pointer can make this module do.
const MAX_DEPTH: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    TooLarge,
    Parse,
    Number,
    DuplicateKey,
    Pointer,
    Depth,
}

impl Refused {
    pub fn as_str(self) -> &'static str {
        match self {
            Refused::TooLarge => "too-large",
            Refused::Parse => "parse",
            Refused::Number => "number",
            Refused::DuplicateKey => "duplicate-key",
            Refused::Pointer => "pointer",
            Refused::Depth => "depth",
        }
    }
}

/// Reads the raw body and refuses what a later value would silently change.
pub fn check(body: &[u8], max_bytes: u64) -> Result<(), Refused> {
    check_within(body, max_bytes, MAX_DEPTH)
}

/// The same checks for a body that becomes a part of a larger one, and so
/// may not use every level itself. `depth` is the deepest value that the
/// body may hold, with its outermost value at 0. It never raises the limit
/// of this module.
pub fn check_within(body: &[u8], max_bytes: u64, depth: usize) -> Result<(), Refused> {
    if body.len() as u64 > max_bytes {
        return Err(Refused::TooLarge);
    }
    check_raw(body, depth.min(MAX_DEPTH), false)
}

/// The checks for a body that is passed on as the text that came and never
/// becomes a value here: the grammar of JSON, UTF-8, the depth and the
/// duplicate member names. A number needs only its grammar, since no value
/// is made of it that could differ from its text, and a string that is not
/// a member name is read without a copy. `depth` is as in `check_within`.
pub fn check_text(body: &[u8], max_bytes: u64, depth: usize) -> Result<(), Refused> {
    // A place in the body fits into 31 bits below, with one bit to spare.
    if body.len() as u64 > max_bytes || body.len() > i32::MAX as usize {
        return Err(Refused::TooLarge);
    }
    check_raw(body, depth.min(MAX_DEPTH), true)
}

// ---------------------------------------------------------------------------
// Raw text checks, before any value is built
// ---------------------------------------------------------------------------

fn check_raw(body: &[u8], limit: usize, as_text: bool) -> Result<(), Refused> {
    // Checked once for the whole body. A check for each character of a
    // string would read the rest of the body every time.
    let text = std::str::from_utf8(body).map_err(|_| Refused::Parse)?;
    let mut scan = Scan {
        bytes: body,
        text,
        at: 0,
        limit,
        as_text,
        names: Vec::new(),
        written: String::new(),
        hasher: std::collections::hash_map::RandomState::new(),
    };
    scan.space();
    scan.value(0)?;
    scan.space();
    if scan.at == body.len() {
        Ok(())
    } else {
        Err(Refused::Parse)
    }
}

struct Scan<'a> {
    bytes: &'a [u8],
    /// The same body as text.
    text: &'a str,
    at: usize,
    /// The deepest value that the body may hold.
    limit: usize,
    /// The body is passed on as text, see `check_text`.
    as_text: bool,
    /// The member names of the objects that are open, for `as_text`.
    names: Vec<Name>,
    /// The names among them that had an escape, written out.
    written: String,
    /// Keyed anew for each body, so that no sender can choose names with
    /// one hash.
    hasher: std::collections::hash_map::RandomState,
}

/// A member name of an object in a body that is passed on as text: a hash
/// of it, where it starts and how long it is, in the body or, with the
/// highest bit of the start, in the names that had an escape and were
/// written out. Twelve bytes for a name, where a set of copies took its
/// length and far more.
type Name = (u32, u32, u32);
const WRITTEN_OUT: u32 = 1 << 31;

impl Scan<'_> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.at).copied()
    }

    fn space(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.at += 1;
        }
    }

    fn literal(&mut self, text: &[u8]) -> Result<(), Refused> {
        if self.bytes.get(self.at..self.at + text.len()) == Some(text) {
            self.at += text.len();
            Ok(())
        } else {
            Err(Refused::Parse)
        }
    }

    fn value(&mut self, depth: usize) -> Result<(), Refused> {
        if depth > self.limit {
            return Err(Refused::Depth);
        }
        self.space();
        match self.peek().ok_or(Refused::Parse)? {
            b'{' if self.as_text => self.object_as_text(depth),
            b'{' => self.object(depth),
            b'[' => self.array(depth),
            b'"' if self.as_text => self.string_to(None).map(|_| ()),
            b'"' => self.string().map(|_| ()),
            b't' => self.literal(b"true"),
            b'f' => self.literal(b"false"),
            b'n' => self.literal(b"null"),
            b'-' | b'0'..=b'9' => self.number(),
            _ => Err(Refused::Parse),
        }
    }

    fn object(&mut self, depth: usize) -> Result<(), Refused> {
        self.at += 1;
        self.space();
        if self.peek() == Some(b'}') {
            self.at += 1;
            return Ok(());
        }
        let mut keys = HashSet::new();
        loop {
            self.space();
            if self.peek() != Some(b'"') {
                return Err(Refused::Parse);
            }
            if !keys.insert(self.string()?) {
                return Err(Refused::DuplicateKey);
            }
            self.space();
            if self.peek() != Some(b':') {
                return Err(Refused::Parse);
            }
            self.at += 1;
            self.value(depth + 1)?;
            self.space();
            match self.peek() {
                Some(b',') => self.at += 1,
                Some(b'}') => {
                    self.at += 1;
                    return Ok(());
                }
                _ => return Err(Refused::Parse),
            }
        }
    }

    /// An object of a body that is passed on as text. The names are not
    /// copied: each is a place in the body, or in `written` when an escape
    /// makes its text differ from what it names, with a hash of what it
    /// names. They are compared when the object ends, by sorting the
    /// hashes. Both lists are shared by all objects of the body, each
    /// using the end of them, so that an object costs no allocation.
    fn object_as_text(&mut self, depth: usize) -> Result<(), Refused> {
        self.at += 1;
        self.space();
        if self.peek() == Some(b'}') {
            self.at += 1;
            return Ok(());
        }
        let (first, kept) = (self.names.len(), self.written.len());
        loop {
            self.space();
            if self.peek() != Some(b'"') {
                return Err(Refused::Parse);
            }
            let quote = self.at;
            let (start, length, name) = if self.string_to(None)? {
                // With an escape: read again, this time written out.
                self.at = quote;
                let start = self.written.len();
                let mut written = std::mem::take(&mut self.written);
                let read = self.string_to(Some(&mut written));
                self.written = written;
                read?;
                let name = self.written.get(start..).unwrap_or("");
                let start = u32::try_from(start).map_err(|_| Refused::TooLarge)?;
                (start | WRITTEN_OUT, name.len() as u32, name)
            } else {
                // Between the quotes. `check_text` bounds the body, so both
                // numbers fit.
                let name = self.text.get(quote + 1..self.at - 1).unwrap_or("");
                (quote as u32 + 1, name.len() as u32, name)
            };
            let hash = self.hasher.hash_one(name) as u32;
            if self.names.len() == self.names.capacity() {
                // A list that doubles holds three times its content for a
                // moment. So it grows by no more than the rest of the body
                // can still need: a further name takes five bytes or more,
                // but for one in each object that is open.
                let left = (self.bytes.len() - self.at) / 5 + MAX_DEPTH + 1;
                self.names.reserve_exact(self.names.len().clamp(4, left));
            }
            self.names.push((hash, start, length));
            self.space();
            if self.peek() != Some(b':') {
                return Err(Refused::Parse);
            }
            self.at += 1;
            self.value(depth + 1)?;
            self.space();
            match self.peek() {
                Some(b',') => self.at += 1,
                Some(b'}') => {
                    self.at += 1;
                    break;
                }
                _ => return Err(Refused::Parse),
            }
        }
        let (text, written) = (self.text, self.written.as_str());
        let name = |&(_, start, length): &Name| -> &str {
            let (from, start) = if start & WRITTEN_OUT == 0 {
                (text, start)
            } else {
                (written, start & !WRITTEN_OUT)
            };
            let start = start as usize;
            from.get(start..start + length as usize).unwrap_or("")
        };
        let names = self.names.get_mut(first..).unwrap_or_default();
        // By hash, which is a comparison of two numbers, and by the name
        // itself only for two that have the same one.
        names.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| name(a).cmp(name(b))));
        let twice = names
            .windows(2)
            .any(|pair| pair[0].0 == pair[1].0 && name(&pair[0]) == name(&pair[1]));
        self.names.truncate(first);
        self.written.truncate(kept);
        if twice {
            return Err(Refused::DuplicateKey);
        }
        Ok(())
    }

    fn array(&mut self, depth: usize) -> Result<(), Refused> {
        self.at += 1;
        self.space();
        if self.peek() == Some(b']') {
            self.at += 1;
            return Ok(());
        }
        loop {
            self.value(depth + 1)?;
            self.space();
            match self.peek() {
                Some(b',') => self.at += 1,
                Some(b']') => {
                    self.at += 1;
                    return Ok(());
                }
                _ => return Err(Refused::Parse),
            }
        }
    }

    fn hex4(&mut self) -> Result<u32, Refused> {
        // Exactly four hex digits, read by hand. A parser of the standard
        // library takes a sign in front of them, and JSON does not: `\u+041`
        // was read as `A` here and is no escape for any JSON parser.
        let digits = self.bytes.get(self.at..self.at + 4).ok_or(Refused::Parse)?;
        let mut value = 0;
        for digit in digits {
            let digit = match digit {
                b'0'..=b'9' => digit - b'0',
                b'a'..=b'f' => digit - b'a' + 10,
                b'A'..=b'F' => digit - b'A' + 10,
                _ => return Err(Refused::Parse),
            };
            value = (value << 4) | u32::from(digit);
        }
        self.at += 4;
        Ok(value)
    }

    fn string(&mut self) -> Result<String, Refused> {
        let mut out = String::new();
        self.string_to(Some(&mut out))?;
        Ok(out)
    }

    /// Reads a string and says whether it had an escape. What the string
    /// holds goes to `out` when there is one. Without one it is only read.
    fn string_to(&mut self, mut out: Option<&mut String>) -> Result<bool, Refused> {
        self.at += 1;
        let mut escaped = false;
        let push = |c: char, out: &mut Option<&mut String>| {
            if let Some(out) = out {
                out.push(c);
            }
        };
        loop {
            let byte = self.peek().ok_or(Refused::Parse)?;
            match byte {
                b'"' => {
                    self.at += 1;
                    return Ok(escaped);
                }
                b'\\' => {
                    escaped = true;
                    self.at += 1;
                    let escape = self.peek().ok_or(Refused::Parse)?;
                    self.at += 1;
                    match escape {
                        b'"' => push('"', &mut out),
                        b'\\' => push('\\', &mut out),
                        b'/' => push('/', &mut out),
                        b'b' => push('\u{8}', &mut out),
                        b'f' => push('\u{c}', &mut out),
                        b'n' => push('\n', &mut out),
                        b'r' => push('\r', &mut out),
                        b't' => push('\t', &mut out),
                        b'u' => {
                            let high = self.hex4()?;
                            let code = if (0xD800..=0xDBFF).contains(&high) {
                                if self.bytes.get(self.at..self.at + 2) != Some(b"\\u") {
                                    return Err(Refused::Parse);
                                }
                                self.at += 2;
                                let low = self.hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err(Refused::Parse);
                                }
                                0x10000 + ((high - 0xD800) << 10) + (low - 0xDC00)
                            } else if (0xDC00..=0xDFFF).contains(&high) {
                                return Err(Refused::Parse);
                            } else {
                                high
                            };
                            push(char::from_u32(code).ok_or(Refused::Parse)?, &mut out);
                        }
                        _ => return Err(Refused::Parse),
                    }
                }
                0..=0x1f => return Err(Refused::Parse),
                _ => {
                    // Everything up to the next quote, escape or control
                    // character. Those are ASCII, so both ends are character
                    // boundaries.
                    let rest = &self.bytes[self.at..];
                    let stop = |b: &u8| matches!(b, b'"' | b'\\' | 0..=0x1f);
                    let end = self.at + rest.iter().position(stop).unwrap_or(rest.len());
                    let run = self.text.get(self.at..end).ok_or(Refused::Parse)?;
                    if let Some(out) = &mut out {
                        out.push_str(run);
                    }
                    self.at = end;
                }
            }
        }
    }

    fn number(&mut self) -> Result<(), Refused> {
        let start = self.at;
        if self.peek() == Some(b'-') {
            self.at += 1;
        }
        let whole = self.at;
        match self.peek() {
            Some(b'0') => {
                self.at += 1;
            }
            Some(b'1'..=b'9') => {
                self.at += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.at += 1;
                }
            }
            _ => return Err(Refused::Parse),
        }
        let whole = &self.bytes[whole..self.at];
        let mut float = false;
        let mut fraction: &[u8] = &[];
        if self.peek() == Some(b'.') {
            float = true;
            self.at += 1;
            let digits = self.at;
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.at += 1;
            }
            if self.at == digits {
                return Err(Refused::Parse);
            }
            fraction = &self.bytes[digits..self.at];
        }
        let mut exponent: (bool, &[u8]) = (false, &[]);
        if matches!(self.peek(), Some(b'e' | b'E')) {
            float = true;
            self.at += 1;
            let negative = self.peek() == Some(b'-');
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.at += 1;
            }
            let digits = self.at;
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.at += 1;
            }
            if self.at == digits {
                return Err(Refused::Parse);
            }
            exponent = (negative, &self.bytes[digits..self.at]);
        }
        let token = std::str::from_utf8(&self.bytes[start..self.at]).map_err(|_| Refused::Parse)?;
        // The text of a number that is passed on is what the client gets,
        // so there is no value here that could differ from it. Only a
        // number that no double holds is refused, because a common parser
        // refuses the whole body for it.
        let kept = if self.as_text {
            fits_a_double(token, whole, fraction, exponent)
        } else {
            number_is_exact(token, float)
        };
        if kept { Ok(()) } else { Err(Refused::Number) }
    }
}

/// Whether a number with these digits is finite as a double. It is decided
/// from where the first digit that is not zero stands, without reading the
/// number: below 10^308 it fits, from 10^309 on it does not. Only a number
/// in between is read, by the parser that a reader of the answer may use.
fn fits_a_double(token: &str, whole: &[u8], fraction: &[u8], exponent: (bool, &[u8])) -> bool {
    // Far more than any double has, and far less than the type holds.
    const MOST: i64 = 1 << 40;
    let (negative, digits) = exponent;
    let mut power: i64 = 0;
    for digit in digits {
        power = (power * 10 + i64::from(digit - b'0')).min(MOST);
    }
    if negative {
        power = -power;
    }
    let not_zero = |digit: &u8| *digit != b'0';
    // The power of ten of the first digit that is not zero.
    let first = if let Some(at) = whole.iter().position(not_zero) {
        power + (whole.len() - at - 1) as i64
    } else if let Some(at) = fraction.iter().position(not_zero) {
        power - at as i64 - 1
    } else {
        return true;
    };
    match first {
        ..=307 => true,
        308 => serde_json::from_str::<f64>(token).is_ok(),
        _ => false,
    }
}

/// A decimal written as sign, significant digits and a power of ten.
struct Decimal {
    negative: bool,
    digits: String,
    exponent: i64,
}

fn decimal(token: &str) -> Option<Decimal> {
    let (negative, rest) = match token.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, token),
    };
    let (mantissa, exponent) = match rest.split_once(['e', 'E']) {
        Some((m, e)) => (m, e.parse::<i64>().ok()?),
        None => (rest, 0),
    };
    let (whole, fraction) = match mantissa.split_once('.') {
        Some((w, f)) => (w, f),
        None => (mantissa, ""),
    };
    if whole.is_empty() && fraction.is_empty() {
        return None;
    }
    let mut digits: String = format!("{whole}{fraction}")
        .chars()
        .skip_while(|c| *c == '0')
        .collect();
    if digits.is_empty() {
        return Some(Decimal {
            negative: false,
            digits,
            exponent: 0,
        });
    }
    // The exponent comes from the upstream and can be at the edge of what
    // the type holds. Past the edge the number has no reading here.
    let mut exponent = exponent.checked_sub(i64::try_from(fraction.len()).ok()?)?;
    while digits.ends_with('0') {
        digits.pop();
        exponent = exponent.checked_add(1)?;
    }
    Some(Decimal {
        negative,
        digits,
        exponent,
    })
}

fn same_decimal(a: &str, b: &str) -> bool {
    match (decimal(a), decimal(b)) {
        (Some(a), Some(b)) => {
            (a.digits.is_empty() && b.digits.is_empty())
                || (a.negative == b.negative && a.digits == b.digits && a.exponent == b.exponent)
        }
        _ => false,
    }
}

/// Whether `token` keeps its value when serde_json stores it.
fn number_is_exact(token: &str, float: bool) -> bool {
    if !float {
        return if token.starts_with('-') {
            token.parse::<i64>().is_ok()
        } else {
            token.parse::<u64>().is_ok()
        };
    }
    // Asked of serde_json itself, since it is what stores the number later.
    // Without its feature `float_roundtrip` it reads some decimals as the
    // neighbouring value, and this check would then refuse them.
    let Ok(value) = serde_json::from_str::<f64>(token) else {
        return false;
    };
    // Compared with what serde_json writes, not with what the standard
    // library prints: for a value in the middle between two shortest
    // decimals the two choose differently.
    value.is_finite()
        && serde_json::to_string(&value).is_ok_and(|written| same_decimal(token, &written))
}

// ---------------------------------------------------------------------------
// Operations
// ---------------------------------------------------------------------------

const MAX_NODES: usize = 10_000;
const MAX_ELEMENTS: usize = 1_000;

/// Applies the operations of the route to a JSON body.
///
/// The raw checks in [`check`] run first, so a duplicate key or a number that
/// would change value never reaches the operations.
pub fn apply(body: &[u8], route: &TransformRoute) -> Result<Vec<u8>, Refused> {
    check(body, route.max_bytes)?;
    let mut value: Value = serde_json::from_slice(body).map_err(|_| Refused::Parse)?;
    for operation in &route.operations {
        let mut budget = Budget::new(match operation {
            TransformOp::Keep { pointers } => pointers.len(),
            _ => 1,
        });
        match operation {
            TransformOp::Remove { pointer } => {
                remove(&mut value, &segments(pointer), &mut budget, 0)?;
            }
            TransformOp::Rename { pointer, to } => {
                rename(&mut value, &segments(pointer), to, &mut budget, 0)?;
            }
            TransformOp::Keep { pointers } => {
                let pointers: Vec<Vec<Segment>> = pointers.iter().map(|p| segments(p)).collect();
                let active: Vec<(usize, usize)> = (0..pointers.len()).map(|i| (i, 0)).collect();
                if !keep(&mut value, &pointers, &active, &mut budget, 0)? {
                    blank(&mut value);
                }
            }
        }
    }
    serde_json::to_vec(&value).map_err(|_| Refused::Parse)
}

/// Takes everything out of a value that `keep` did not list and leaves
/// its place.
fn blank(value: &mut Value) {
    *value = match value {
        Value::Object(_) => Value::Object(Map::new()),
        Value::Array(_) => Value::Array(Vec::new()),
        _ => Value::Null,
    };
}

#[derive(PartialEq)]
enum Segment {
    Token(String),
    Star,
}

fn segments(pointer: &str) -> Vec<Segment> {
    pointer
        .split('/')
        .skip(1)
        .map(|raw| {
            let text = raw.replace("~1", "/").replace("~0", "~");
            if text == "*" {
                Segment::Star
            } else {
                Segment::Token(text)
            }
        })
        .collect()
}

fn array_index(text: &str) -> Option<usize> {
    if text == "0" {
        return Some(0);
    }
    if text.starts_with(['1', '2', '3', '4', '5', '6', '7', '8', '9'])
        && text.bytes().all(|b| b.is_ascii_digit())
    {
        text.parse().ok()
    } else {
        None
    }
}

struct Budget {
    nodes: usize,
    elements: Vec<usize>,
}

impl Budget {
    fn new(pointers: usize) -> Self {
        Self {
            nodes: 0,
            elements: vec![0; pointers.max(1)],
        }
    }

    fn node(&mut self) -> Result<(), Refused> {
        self.nodes += 1;
        if self.nodes > MAX_NODES {
            return Err(Refused::Pointer);
        }
        Ok(())
    }

    fn element(&mut self, pointer: usize) -> Result<(), Refused> {
        let count = self.elements.get_mut(pointer).ok_or(Refused::Pointer)?;
        *count += 1;
        if *count > MAX_ELEMENTS {
            return Err(Refused::Pointer);
        }
        Ok(())
    }
}

fn remove(
    value: &mut Value,
    segments: &[Segment],
    budget: &mut Budget,
    depth: usize,
) -> Result<usize, Refused> {
    if depth > MAX_DEPTH {
        return Err(Refused::Depth);
    }
    budget.node()?;
    let Some(first) = segments.first() else {
        return Err(Refused::Pointer);
    };
    match value {
        Value::Object(map) => match first {
            Segment::Star => Ok(0),
            Segment::Token(key) => {
                if segments.len() == 1 {
                    Ok(usize::from(map.remove(key).is_some()))
                } else if let Some(child) = map.get_mut(key) {
                    remove(child, &segments[1..], budget, depth + 1)
                } else {
                    Ok(0)
                }
            }
        },
        Value::Array(items) => match first {
            Segment::Star => {
                if segments.len() == 1 {
                    let count = items.len();
                    items.clear();
                    Ok(count)
                } else {
                    let mut count = 0;
                    for item in items.iter_mut() {
                        budget.element(0)?;
                        count += remove(item, &segments[1..], budget, depth + 1)?;
                    }
                    Ok(count)
                }
            }
            Segment::Token(text) => {
                let Some(index) = array_index(text) else {
                    return Ok(0);
                };
                if segments.len() == 1 {
                    if index < items.len() {
                        items.remove(index);
                        Ok(1)
                    } else {
                        Ok(0)
                    }
                } else if let Some(child) = items.get_mut(index) {
                    remove(child, &segments[1..], budget, depth + 1)
                } else {
                    Ok(0)
                }
            }
        },
        _ => Ok(0),
    }
}

fn rename(
    value: &mut Value,
    segments: &[Segment],
    to: &str,
    budget: &mut Budget,
    depth: usize,
) -> Result<(), Refused> {
    if depth > MAX_DEPTH {
        return Err(Refused::Depth);
    }
    budget.node()?;
    let Some(first) = segments.first() else {
        return Err(Refused::Pointer);
    };
    match value {
        Value::Object(map) => match first {
            Segment::Star => Ok(()),
            Segment::Token(key) => {
                if segments.len() == 1 {
                    if let Some(value) = map.remove(key) {
                        if map.contains_key(to) {
                            map.insert(key.clone(), value);
                            return Err(Refused::Pointer);
                        }
                        map.insert(to.to_owned(), value);
                    }
                    Ok(())
                } else if let Some(child) = map.get_mut(key) {
                    rename(child, &segments[1..], to, budget, depth + 1)
                } else {
                    Ok(())
                }
            }
        },
        Value::Array(items) => {
            if segments.len() == 1 {
                return Ok(());
            }
            match first {
                Segment::Star => {
                    for item in items.iter_mut() {
                        budget.element(0)?;
                        rename(item, &segments[1..], to, budget, depth + 1)?;
                    }
                    Ok(())
                }
                Segment::Token(text) => {
                    if let Some(index) = array_index(text)
                        && let Some(child) = items.get_mut(index)
                    {
                        rename(child, &segments[1..], to, budget, depth + 1)?;
                    }
                    Ok(())
                }
            }
        }
        _ => Ok(()),
    }
}

fn keep(
    value: &mut Value,
    pointers: &[Vec<Segment>],
    active: &[(usize, usize)],
    budget: &mut Budget,
    depth: usize,
) -> Result<bool, Refused> {
    if depth > MAX_DEPTH {
        return Err(Refused::Depth);
    }
    budget.node()?;
    if active
        .iter()
        .any(|(pointer, at)| pointers[*pointer].len() == *at)
    {
        return Ok(true);
    }
    match value {
        Value::Object(map) => {
            let keys: Vec<String> = map.keys().cloned().collect();
            let mut kept = false;
            for key in keys {
                let next: Vec<(usize, usize)> = active
                    .iter()
                    .filter(|(pointer, at)| {
                        matches!(pointers[*pointer].get(*at), Some(Segment::Token(name)) if name == &key)
                    })
                    .map(|(pointer, at)| (*pointer, at + 1))
                    .collect();
                if next.is_empty() {
                    map.remove(&key);
                    continue;
                }
                let survives = match map.get_mut(&key) {
                    Some(child) => keep(child, pointers, &next, budget, depth + 1)?,
                    None => false,
                };
                if survives {
                    kept = true;
                } else {
                    map.remove(&key);
                }
            }
            Ok(kept)
        }
        Value::Array(items) => {
            // An element that keeps nothing stays in its place without its
            // content, so that the elements after it keep their index.
            let mut kept = false;
            for (index, item) in items.iter_mut().enumerate() {
                let mut next = Vec::new();
                for (pointer, at) in active {
                    match pointers[*pointer].get(*at) {
                        Some(Segment::Star) => {
                            budget.element(*pointer)?;
                            next.push((*pointer, at + 1));
                        }
                        Some(Segment::Token(text)) if array_index(text) == Some(index) => {
                            next.push((*pointer, at + 1));
                        }
                        _ => {}
                    }
                }
                if !next.is_empty() && keep(item, pointers, &next, budget, depth + 1)? {
                    kept = true;
                } else {
                    blank(item);
                }
            }
            Ok(kept)
        }
        _ => Ok(false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reason(body: &str) -> Refused {
        check(body.as_bytes(), 1 << 20).unwrap_err()
    }

    #[test]
    fn duplicate_keys_are_refused() {
        assert_eq!(reason(r#"{"a":1,"a":2}"#), Refused::DuplicateKey);
        assert_eq!(reason(r#"{"a":1,"\u0061":2}"#), Refused::DuplicateKey);
        assert!(check(br#"{"a":{"a":1}}"#, 1 << 20).is_ok());
    }

    /// An exponent at the edge of the type is refused and does not stop the
    /// thread, in a debug build either.
    #[test]
    fn an_exponent_at_the_edge_is_refused() {
        for token in [
            "1.0e-9223372036854775808",
            "10e9223372036854775807",
            "1.5e-9223372036854775808",
            "100e9223372036854775806",
        ] {
            assert!(decimal(token).is_none(), "{token}");
            assert!(!number_is_exact(token, true), "{token}");
        }
        assert!(decimal("1e9223372036854775807").is_some());
    }

    #[test]
    fn numbers_that_change_value_are_refused() {
        for body in [
            r#"{"n":18446744073709551616}"#,
            r#"{"n":-9223372036854775809}"#,
            r#"{"n":0.1000000000000000000001}"#,
            r#"{"n":9007199254740993.0}"#,
            r#"{"n":1e400}"#,
            r#"{"n":1e-400}"#,
        ] {
            assert_eq!(reason(body), Refused::Number, "{body}");
        }
    }

    #[test]
    fn a_number_that_would_be_written_with_other_digits_is_refused() {
        // The value lies in the middle between .2 and .3 at this size. The
        // standard library prints it with .3 and serde_json writes .2, so
        // the answer would have another decimal than the upstream sent.
        let body = br#"{"n":626626662666363.3}"#;
        let route = TransformRoute {
            max_bytes: 1 << 20,
            operations: vec![],
        };
        match apply(body, &route) {
            Ok(out) => assert_eq!(out, body, "{}", String::from_utf8_lossy(&out)),
            Err(refused) => assert_eq!(refused, Refused::Number),
        }
        // What is written is always accepted when it comes in again.
        for body in [
            &br#"{"n":626626662666363.2}"#[..],
            br#"{"n":0.1}"#,
            br#"{"n":1.5e300}"#,
        ] {
            let out = apply(body, &route).unwrap();
            assert_eq!(
                check(&out, u64::MAX),
                Ok(()),
                "{}",
                String::from_utf8_lossy(&out)
            );
        }
    }

    #[test]
    fn decimals_are_read_as_the_standard_library_reads_them() {
        // These three came back as a neighbouring value before the feature
        // `float_roundtrip` of serde_json was on.
        for token in ["80499574e-270", "7871e-283", "14403e-130"] {
            let read: f64 = serde_json::from_str(token).unwrap();
            assert_eq!(read.to_bits(), token.parse::<f64>().unwrap().to_bits());
            assert!(
                check(format!("[{token}]").as_bytes(), 1 << 20).is_ok(),
                "{token}"
            );
        }
    }

    #[test]
    fn numbers_with_the_same_value_are_accepted() {
        for body in [
            r#"{"a":10.50,"b":1.0E3,"c":-0.0}"#,
            r#"{"a":0,"b":-1,"c":1.5,"d":0.1}"#,
        ] {
            assert!(check(body.as_bytes(), 1 << 20).is_ok(), "{body}");
        }
    }

    #[test]
    fn strings_that_look_like_numbers_or_keys_are_accepted() {
        let body = r#"{"a":"10.50","b":"{\"x\":1,\"x\":2}","c":"1e400"}"#;
        assert!(check(body.as_bytes(), 1 << 20).is_ok());
    }

    #[test]
    fn strings_keep_every_character_and_end_where_they_end() {
        assert!(check(r#"{"é":"日本語 \" \\ 😀","e\u0301":1}"#.as_bytes(), 1 << 20).is_ok());
        assert_eq!(reason(r#"{"é":1,"\u00e9":2}"#), Refused::DuplicateKey);
        assert_eq!(reason(r#"{"a\\":1,"a\u005c":2}"#), Refused::DuplicateKey);
        assert_eq!(reason("{\"a\":\"x\ny\"}"), Refused::Parse);
        assert_eq!(reason(r#"{"a":"x"#), Refused::Parse);
        assert_eq!(check(b"{\"a\":\"\xff\"}", 1 << 20), Err(Refused::Parse));
    }

    #[test]
    fn a_long_string_is_read_once() {
        // Each character once checked the rest of the body, which took
        // seconds for a body of this size.
        let body = format!("{{\"a\":\"{}\"}}", "x".repeat(1 << 20));
        let start = std::time::Instant::now();
        assert!(check(body.as_bytes(), 2 << 20).is_ok());
        assert!(start.elapsed() < std::time::Duration::from_secs(1));
    }

    #[test]
    fn depth_over_32_is_refused() {
        let body = format!("{}0{}", "[".repeat(33), "]".repeat(33));
        assert_eq!(reason(&body), Refused::Depth);
    }

    #[test]
    fn invalid_json_is_refused() {
        for body in ["{", r#"{"a":}"#, r#"{"a":1} x"#] {
            assert_eq!(reason(body), Refused::Parse, "{body}");
        }
    }

    #[test]
    fn the_size_limit_comes_first() {
        assert_eq!(check(br#"{"a":1}"#, 5).unwrap_err(), Refused::TooLarge);
        assert!(check(br#"{"a":1}"#, 7).is_ok());
    }
}

#[cfg(test)]
mod ops_tests {
    use super::*;

    fn route(operations: Vec<TransformOp>) -> TransformRoute {
        TransformRoute {
            max_bytes: 1 << 20,
            operations,
        }
    }

    fn remove(pointer: &str) -> TransformOp {
        TransformOp::Remove {
            pointer: pointer.into(),
        }
    }

    fn rename(pointer: &str, to: &str) -> TransformOp {
        TransformOp::Rename {
            pointer: pointer.into(),
            to: to.into(),
        }
    }

    fn keep(pointers: &[&str]) -> TransformOp {
        TransformOp::Keep {
            pointers: pointers.iter().map(|p| (*p).into()).collect(),
        }
    }

    fn out(body: &str, operations: Vec<TransformOp>) -> Value {
        let bytes = apply(body.as_bytes(), &route(operations)).unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    fn reason(body: &str, operations: Vec<TransformOp>) -> Refused {
        apply(body.as_bytes(), &route(operations)).unwrap_err()
    }

    #[test]
    fn remove_and_rename_nested() {
        let value = out(
            r#"{"a":{"b":1,"c":2},"d":3}"#,
            vec![remove("/a/b"), rename("/a/c", "e")],
        );
        assert_eq!(value, serde_json::json!({"a":{"e":2},"d":3}));
    }

    #[test]
    fn keep_with_arrays_and_star() {
        let value = out(
            r#"{"data":{"items":[{"id":1,"name":"a","secret":"x"},{"id":2,"name":"b","secret":"y"}],"other":1},"top":2}"#,
            vec![keep(&["/data/items/*/id"])],
        );
        assert_eq!(
            value,
            serde_json::json!({"data":{"items":[{"id":1},{"id":2}]}})
        );
    }

    #[test]
    fn keep_leaves_array_elements_at_their_index() {
        let body = r#"{"items":[{"id":1,"secret":"x"},"plain",{"id":3},[7],{"secret":"y"}]}"#;
        let value = out(body, vec![keep(&["/items/2/id"])]);
        let expected = serde_json::json!({"items":[{},null,{"id":3},[],{}]});
        assert_eq!(value, expected);
        // With `*`, an element without the member stays as an empty one.
        let value = out(body, vec![keep(&["/items/*/id"])]);
        let expected = serde_json::json!({"items":[{"id":1},null,{"id":3},[],{}]});
        assert_eq!(value, expected);
        // Nothing of the array is listed, so its member goes.
        let value = out(body, vec![keep(&["/items/*/absent", "/other"])]);
        assert_eq!(value, serde_json::json!({}));
    }

    #[test]
    fn the_output_passes_the_checks_of_the_input() {
        let body = r#"{"n":[10.50,1.0E3,-0.0,-0,1e300,5e-324,18446744073709551615,-9223372036854775808,0.1],"s":"é\u0000\ud83d\ude00\"\\","a":[{"b":1,"c":[[]]}]}"#;
        for operation in [remove("/a/*/b"), rename("/s", "t"), keep(&["/n", "/a/*/c"])] {
            let bytes = apply(body.as_bytes(), &route(vec![operation])).unwrap();
            assert_eq!(
                check(&bytes, u64::MAX),
                Ok(()),
                "{}",
                String::from_utf8_lossy(&bytes)
            );
            let again: Value = serde_json::from_slice(&bytes).unwrap();
            let first: Value = serde_json::from_slice(body.as_bytes()).unwrap();
            assert_eq!(again["n"], first["n"]);
        }
    }

    #[test]
    fn star_matches_array_elements_only() {
        let value = out(r#"{"a":{"b":1}}"#, vec![remove("/a/*/b")]);
        assert_eq!(value, serde_json::json!({"a":{"b":1}}));
        let value = out(r#"{"a":{"b":1}}"#, vec![remove("/a/*")]);
        assert_eq!(value, serde_json::json!({"a":{"b":1}}));
    }

    #[test]
    fn missing_pointer_is_a_no_op() {
        let value = out(r#"{"a":1}"#, vec![remove("/x/y")]);
        assert_eq!(value, serde_json::json!({"a":1}));
    }

    #[test]
    fn rename_onto_an_existing_member_is_refused() {
        assert_eq!(
            reason(r#"{"a":1,"b":2}"#, vec![rename("/a", "b")]),
            Refused::Pointer
        );
    }

    #[test]
    fn operations_run_in_the_configured_order() {
        let body = r#"{"a":1,"b":2}"#;
        assert_eq!(
            out(body, vec![rename("/a", "c"), remove("/c")]),
            serde_json::json!({"b":2})
        );
        assert_eq!(
            out(body, vec![remove("/c"), rename("/a", "c")]),
            serde_json::json!({"b":2,"c":1})
        );
    }

    #[test]
    fn a_respelled_number_keeps_its_value() {
        let value = out(r#"{"a":10.50,"b":1.0E3}"#, vec![remove("/x")]);
        assert_eq!(value["a"], serde_json::json!(10.5));
        assert_eq!(value["b"], serde_json::json!(1000.0));
    }

    #[test]
    fn a_unicode_string_is_intact() {
        let value = out(r#"{"a":"日本語 😀 é"}"#, vec![remove("/x")]);
        assert_eq!(value["a"], "日本語 😀 é");
    }

    #[test]
    fn output_keys_are_sorted() {
        let bytes = apply(br#"{"z":1,"a":2,"m":3}"#, &route(vec![remove("/x")])).unwrap();
        assert_eq!(String::from_utf8(bytes).unwrap(), r#"{"a":2,"m":3,"z":1}"#);
    }

    #[test]
    fn a_thousand_and_one_elements_are_refused() {
        let items: Vec<Value> = (0..1001).map(|id| serde_json::json!({"id": id})).collect();
        let body = serde_json::json!({"a": items}).to_string();
        assert_eq!(reason(&body, vec![keep(&["/a/*/id"])]), Refused::Pointer);
    }

    #[test]
    fn keep_with_many_pointers_stays_within_the_node_budget() {
        let fields: Vec<String> = (0..16).map(|i| format!(r#""f{i}":{i}"#)).collect();
        let object = format!("{{{}}}", fields.join(","));
        let items = format!("[{}]", vec![object.as_str(); 100].join(","));
        let body = format!(r#"{{"items":{items}}}"#);
        let pointers: Vec<String> = (0..16).map(|i| format!("/items/*/f{i}")).collect();
        let pointers: Vec<&str> = pointers.iter().map(String::as_str).collect();
        let value = out(&body, vec![keep(&pointers)]);
        assert_eq!(value["items"].as_array().unwrap().len(), 100);
    }

    #[test]
    fn the_worst_case_within_the_limits_finishes_quickly() {
        let items: Vec<Value> = (0..20000)
            .map(|id| serde_json::json!({"id": id, "name": "x", "secret": "y"}))
            .collect();
        let body = serde_json::json!({"items": items}).to_string();
        assert!(body.len() <= (1 << 20), "body is {} bytes", body.len());
        let operations = (0..16)
            .map(|i| match i % 4 {
                0 => keep(&["/items/*/id", "/items/*/name"]),
                1 => remove("/items/*/secret"),
                2 => rename("/items/*/name", "label"),
                _ => remove("/missing/*/field"),
            })
            .collect();
        let started = std::time::Instant::now();
        let _ = apply(body.as_bytes(), &route(operations));
        assert!(
            started.elapsed() < std::time::Duration::from_secs(10),
            "took {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn invalid_json_and_a_large_body_are_refused() {
        assert_eq!(reason("{", vec![remove("/a")]), Refused::Parse);
        let route = TransformRoute {
            max_bytes: 5,
            operations: vec![remove("/a")],
        };
        assert_eq!(apply(br#"{"a":1}"#, &route).unwrap_err(), Refused::TooLarge);
    }
}
