//! String matching for compiled policies.

use std::borrow::Cow;

use regex::{Regex, RegexBuilder};

use crate::error::EngineError;
use crate::ir::StrMatch;

/// Upper bound on the compiled size of one regular expression, in bytes.
pub const REGEX_SIZE_LIMIT: usize = 1 << 20;

/// Upper bound on the memory of the lazy DFA cache of one regular expression, in bytes.
pub const REGEX_DFA_SIZE_LIMIT: usize = 2 << 20;

/// Upper bound on the length of a regular expression source, in bytes.
pub const REGEX_SOURCE_LIMIT: usize = 4096;

/// A [`StrMatch`] prepared for repeated evaluation.
///
/// Regular expressions are compiled once here, with a size limit, by an
/// engine that guarantees linear time matching.
#[derive(Debug, Clone)]
pub struct Matcher {
    kind: Kind,
}

#[derive(Debug, Clone)]
enum Kind {
    Exact(String),
    Prefix(String),
    Suffix(String),
    Contains(String),
    Regex(Regex),
}

impl Matcher {
    /// Prepares a matcher. Fails when a pattern is invalid or too large.
    pub fn new(spec: &StrMatch) -> Result<Self, EngineError> {
        let kind = match spec {
            StrMatch::Exact(value) => Kind::Exact(value.clone()),
            StrMatch::Prefix(value) => Kind::Prefix(value.clone()),
            StrMatch::Suffix(value) => Kind::Suffix(value.clone()),
            StrMatch::Contains(value) => Kind::Contains(value.clone()),
            StrMatch::Regex(pattern) => Kind::Regex(compile(&pattern.source)?),
        };
        Ok(Self { kind })
    }

    /// Returns true when the normalized path of a request matches. `exact`
    /// and `prefix` name a place and are read as [`path_is`] and
    /// [`path_under`] read one. The other operators look at the text.
    pub fn is_path_match(&self, path: &str) -> bool {
        match &self.kind {
            Kind::Exact(value) => path_is(value, path),
            Kind::Prefix(value) => path_under(value, path),
            _ => self.is_match(path),
        }
    }

    /// Returns true when `haystack` matches.
    pub fn is_match(&self, haystack: &str) -> bool {
        match &self.kind {
            Kind::Exact(value) => haystack == value,
            Kind::Prefix(value) => haystack.starts_with(value.as_str()),
            Kind::Suffix(value) => haystack.ends_with(value.as_str()),
            Kind::Contains(value) => haystack.contains(value.as_str()),
            Kind::Regex(regex) => regex.is_match(haystack),
        }
    }
}

/// The path without its path parameters: in each segment, a `;` and what
/// follows it are dropped, and a segment of which nothing is left is gone.
fn bare(path: &str) -> Cow<'_, str> {
    if !path.contains(';') {
        return Cow::Borrowed(path);
    }
    let mut out = String::with_capacity(path.len());
    for segment in path.split('/').skip(1) {
        let name = segment.split(';').next().unwrap_or("");
        if name.is_empty() && !segment.is_empty() {
            continue;
        }
        out.push('/');
        out.push_str(name);
    }
    if out.is_empty() {
        out.push('/');
    }
    Cow::Owned(out)
}

fn without_slash(path: &str) -> &str {
    match path.strip_suffix('/') {
        Some(rest) if !rest.is_empty() => rest,
        _ => path,
    }
}

fn starts(text: &str, prefix: &str) -> bool {
    text.len() >= prefix.len()
        && text.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
}

/// Whether a normalized path is the place `expected`.
///
/// An upstream may read `/a`, `/a/`, `/a;x` and `/A` as one place, and the
/// proxy cannot know. So a place is matched as the most lenient upstream
/// reads it: without a slash at the end, without path parameters, and
/// without a difference between upper and lower case in ASCII. What matched
/// byte for byte still matches. See ADR 0046.
pub fn path_is(expected: &str, path: &str) -> bool {
    expected == path || without_slash(&bare(path)).eq_ignore_ascii_case(without_slash(expected))
}

/// Whether a normalized path starts with `prefix`, read as [`path_is`]
/// reads a place. A prefix that ends in a slash also takes the place itself:
/// `/a/` takes `/a`.
pub fn path_under(prefix: &str, path: &str) -> bool {
    if path.starts_with(prefix) {
        return true;
    }
    let bare = bare(path);
    starts(&bare, prefix)
        || (prefix.ends_with('/') && bare.len() + 1 == prefix.len() && starts(prefix, &bare))
}

fn compile(source: &str) -> Result<Regex, EngineError> {
    let invalid = |message: String| EngineError::InvalidPattern {
        pattern: source.to_string(),
        message,
    };
    if source.len() > REGEX_SOURCE_LIMIT {
        return Err(invalid(format!(
            "pattern is longer than {REGEX_SOURCE_LIMIT} bytes"
        )));
    }
    RegexBuilder::new(source)
        .size_limit(REGEX_SIZE_LIMIT)
        .dfa_size_limit(REGEX_DFA_SIZE_LIMIT)
        .build()
        .map_err(|error| invalid(error.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::Pattern;

    fn regex(source: &str) -> StrMatch {
        StrMatch::Regex(Pattern {
            source: source.to_string(),
        })
    }

    fn matcher(spec: StrMatch) -> Matcher {
        Matcher::new(&spec).unwrap()
    }

    #[test]
    fn exact() {
        let m = matcher(StrMatch::Exact("/admin".into()));
        assert!(m.is_match("/admin"));
        assert!(!m.is_match("/admin/"));
        assert!(!m.is_match("/Admin"));
    }

    #[test]
    fn prefix() {
        let m = matcher(StrMatch::Prefix("/admin".into()));
        assert!(m.is_match("/admin"));
        assert!(m.is_match("/admin/users"));
        assert!(!m.is_match("/api/admin"));
    }

    #[test]
    fn suffix() {
        let m = matcher(StrMatch::Suffix(".php".into()));
        assert!(m.is_match("/index.php"));
        assert!(!m.is_match("/index.php/x"));
    }

    #[test]
    fn contains() {
        let m = matcher(StrMatch::Contains("..".into()));
        assert!(m.is_match("/a/../b"));
        assert!(!m.is_match("/a/b"));
    }

    #[test]
    fn empty_needle_follows_string_semantics() {
        assert!(matcher(StrMatch::Prefix(String::new())).is_match("anything"));
        assert!(matcher(StrMatch::Contains(String::new())).is_match(""));
        assert!(!matcher(StrMatch::Exact(String::new())).is_match("x"));
    }

    #[test]
    fn regex_is_unanchored_unless_the_pattern_anchors() {
        let m = matcher(regex(r"(?i)\b(sqlmap|nikto|masscan)\b"));
        assert!(m.is_match("Mozilla/5.0 SQLMap/1.7"));
        assert!(!m.is_match("Mozilla/5.0"));

        let anchored = matcher(regex(r"^/v[0-9]+/users/[0-9]+$"));
        assert!(anchored.is_match("/v1/users/42"));
        assert!(!anchored.is_match("/v1/users/42/orders"));
    }

    #[test]
    fn invalid_pattern_is_reported_with_its_source() {
        let error = Matcher::new(&regex("(unclosed")).unwrap_err();
        match error {
            EngineError::InvalidPattern { pattern, message } => {
                assert_eq!(pattern, "(unclosed");
                assert!(!message.is_empty());
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[test]
    fn backreferences_and_lookaround_are_rejected() {
        for source in [r"(a)\1", r"a(?=b)", r"(?<!a)b"] {
            assert!(
                matches!(
                    Matcher::new(&regex(source)),
                    Err(EngineError::InvalidPattern { .. })
                ),
                "{source}"
            );
        }
    }

    #[test]
    fn oversized_pattern_is_rejected() {
        let compiled_too_large = regex(r"[\pL\pN]{1000}[\pL\pN]{1000}");
        assert!(matches!(
            Matcher::new(&compiled_too_large),
            Err(EngineError::InvalidPattern { .. })
        ));

        let source_too_long = regex(&"a".repeat(REGEX_SOURCE_LIMIT + 1));
        assert!(matches!(
            Matcher::new(&source_too_long),
            Err(EngineError::InvalidPattern { .. })
        ));
    }

    #[test]
    fn pathological_input_finishes_quickly() {
        let m = matcher(regex(r"^(a+)+$"));
        let haystack = format!("{}!", "a".repeat(50_000));
        let started = std::time::Instant::now();
        assert!(!m.is_match(&haystack));
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
    }
}
