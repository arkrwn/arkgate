//! Compiled CRS subset. The caller supplies one complete direction at a time.
// contract
use crate::{EngineError, ir::StrMatch, matcher::Matcher};
use serde::{Deserialize, Serialize};
use std::{collections::HashSet, num::NonZeroU32};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Target {
    RequestMethod,
    RequestHeader(String),
    RequestBody,
    ResponseHeader(String),
    ResponseBody,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub id: NonZeroU32,
    pub target: Target,
    pub matcher: StrMatch,
    pub negated: bool,
    pub points: NonZeroU32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Program {
    pub inbound: NonZeroU32,
    pub outbound: NonZeroU32,
    pub rules: Vec<Rule>,
}

pub enum Direction<'a> {
    Request { method: &'a str },
    Response,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct Score {
    pub points: u32,
    pub matched: Vec<NonZeroU32>,
    pub blocked: bool,
}

pub struct Prepared {
    program: Program,
    matchers: Vec<Matcher>,
}

impl Program {
    pub fn prepare(self) -> Result<Prepared, EngineError> {
        let mut seen = HashSet::new();
        let mut matchers = Vec::new();
        for rule in &self.rules {
            if !seen.insert(rule.id) {
                return Err(EngineError::Rejected("duplicate CRS rule"));
            }
            matchers.push(Matcher::new(&rule.matcher)?);
        }
        Ok(Prepared {
            program: self,
            matchers,
        })
    }
}

impl Prepared {
    /// Evaluate a rule once even if multiple header values match.
    /// Missing values cannot trigger a negated operator.
    pub fn evaluate(
        &self,
        direction: Direction<'_>,
        headers: &[(String, String)],
        body: Option<&str>,
    ) -> Score {
        let threshold = match direction {
            Direction::Request { .. } => self.program.inbound,
            Direction::Response => self.program.outbound,
        };
        let mut points = 0u32;
        let mut matched = Vec::new();
        for (rule, matcher) in self.program.rules.iter().zip(&self.matchers) {
            let hit = |v: &str| matcher.is_match(v) != rule.negated;
            let applies = match (&direction, &rule.target) {
                (Direction::Request { method }, Target::RequestMethod) => hit(method),
                (Direction::Request { .. }, Target::RequestHeader(name))
                | (Direction::Response, Target::ResponseHeader(name)) => headers
                    .iter()
                    .any(|(key, value)| key.eq_ignore_ascii_case(name) && hit(value)),
                (Direction::Request { .. }, Target::RequestBody)
                | (Direction::Response, Target::ResponseBody) => body.is_some_and(hit),
                _ => false,
            };
            if applies {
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
    use crate::ir::Pattern;
    fn program() -> Program {
        let n = |i| NonZeroU32::new(i).unwrap();
        let rule = |id, target| Rule {
            id: n(id),
            target,
            matcher: StrMatch::Exact("ok".into()),
            negated: true,
            points: n(3),
        };
        Program {
            inbound: n(5),
            outbound: n(3),
            rules: vec![
                rule(1, Target::RequestHeader("x-case".into())),
                rule(2, Target::RequestBody),
                rule(3, Target::ResponseBody),
            ],
        }
    }

    #[test]
    fn independent_scores_and_absent_values() {
        let p = program();
        let json = serde_json::to_string(&p).unwrap();
        assert_eq!(p, serde_json::from_str::<Program>(&json).unwrap());
        let engine = p.prepare().unwrap();
        let request = || Direction::Request { method: "GET" };
        let headers = vec![("X-Case".into(), "other".into()); 2];
        assert_eq!(engine.evaluate(request(), &[], None).points, 0);
        let first = engine.evaluate(request(), &headers, None);
        assert_eq!(first.points, 3);
        assert!(!first.blocked);
        let second = engine.evaluate(request(), &headers, Some("other"));
        assert_eq!(
            second.matched.iter().map(|id| id.get()).collect::<Vec<_>>(),
            [1, 2]
        );
        assert!(second.blocked);
        let response = engine.evaluate(Direction::Response, &headers, Some("other"));
        assert_eq!(response.points, 3);
        assert!(response.blocked);
    }

    #[test]
    fn invalid_programs_fail_before_evaluation() {
        let mut p = program();
        p.rules.push(p.rules[0].clone());
        assert!(p.prepare().is_err());
        let mut p = program();
        p.rules[0].matcher = StrMatch::Regex(Pattern { source: "(".into() });
        assert!(p.prepare().is_err());
    }
}
