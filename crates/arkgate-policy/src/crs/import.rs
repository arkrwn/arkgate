//! Conservative translation of SecLang rules with stock CRS score weights.
//!
//! A rule is translated only when every part of it can be represented.
//! Anything else is skipped as a whole and reported with a reason.
//!
//! Control rules that skip rules or remove targets are resolved here. A
//! condition on a known setting is decided at import. A condition on the
//! request becomes a condition of each rule it affects. A control rule that
//! cannot be read causes every rule it could affect to be skipped.
use super::{Entry, Outcome, Program, Report};
use arkgate_engine::crs::Removal;
use arkgate_engine::{
    crs::{Key, Link, Operator, Rule, Selector, Transform, Variable},
    ir::Pattern,
};
use std::{collections::HashSet, num::NonZeroU32};

/// Category counters that stock CRS only reads when it writes a log line.
const REPORTING_SCORES: [&str; 8] = [
    "sql_injection",
    "xss",
    "rfi",
    "lfi",
    "rce",
    "php_injection",
    "http_violation",
    "session_fixation",
];

/// One `SecRule` directive, split into its three parts.
struct Statement {
    line: usize,
    variables: String,
    operator: String,
    actions: Vec<(String, String)>,
}

impl Statement {
    fn has(&self, name: &str) -> bool {
        self.actions.iter().any(|(n, _)| n == name)
    }

    fn value(&self, name: &str) -> Option<&str> {
        self.actions
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }
}

/// Import choices that stock CRS exposes as setup variables.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Options {
    /// Keep `XML://@*` on attack rules, as `tx.crs_xml_attr_inspect=1` does.
    pub xml_attributes: bool,
}

/// Control rules whose effect is part of the transaction builder.
const BUILT_IN: [u32; 4] = [901340, 901350, 901360, 901370];

/// Control rules that exempt a web server's own loopback probes.
const NOT_CARRIED: [u32; 2] = [905100, 905110];

/// What a control rule does to the rules it covers.
#[derive(Clone)]
enum Effect {
    Always,
    When(Vec<Link>),
    Unknown,
}

enum Scope {
    /// Rules of one phase up to a marker.
    Marker(String, u8),
    /// The next rules of one phase.
    Next(usize, u8),
    /// Every later rule carrying a tag.
    Tag(String),
    /// One target of every later rule carrying a tag.
    Target(String, Option<Variable>),
}

struct Control {
    source: u32,
    scope: Scope,
    effect: Effect,
    /// Markers of conditional skips that were open when this was set. The
    /// rule may not have run, so its effect is only known inside them.
    within: Vec<String>,
}

/// Decides a condition on a setup variable that has a fixed value here.
fn decided(chain: &[Statement], options: Options) -> Option<bool> {
    let [only] = chain else { return None };
    let (count, name) = match only.variables.strip_prefix('&') {
        Some(rest) => (true, rest),
        None => (false, only.variables.as_str()),
    };
    let value = match name.strip_prefix("TX:")?.to_ascii_lowercase().as_str() {
        "detection_paranoia_level" => 1,
        "sampling_percentage" => 100,
        "enforce_bodyproc_urlencoded" | "early_blocking" | "crs_skip_response_analysis" => 0,
        "crs_xml_attr_inspect" => i64::from(options.xml_attributes),
        _ => return None,
    };
    let value = if count { 1 } else { value };
    let (negated, text) = match only.operator.strip_prefix('!') {
        Some(rest) => (true, rest),
        None => (false, only.operator.as_str()),
    };
    let (name, operand) = text.split_once(' ')?;
    let operand: i64 = operand.trim().parse().ok()?;
    let holds = match name {
        "@eq" => value == operand,
        "@gt" => value > operand,
        "@ge" => value >= operand,
        "@lt" => value < operand,
        "@le" => value <= operand,
        _ => return None,
    };
    Some(holds != negated)
}

/// Registers what a control rule does and describes it for the report.
fn control(
    id: u32,
    phase: u8,
    chain: &[Statement],
    options: Options,
    data: &dyn Fn(&str) -> Option<String>,
    controls: &mut Vec<Control>,
) -> String {
    // A control rule inside a skipped range may itself not run.
    let mut uncertain = false;
    let mut within = Vec::new();
    for earlier in controls.iter() {
        match (&earlier.scope, &earlier.effect) {
            (Scope::Marker(_, p) | Scope::Next(_, p), _) if *p != phase => {}
            (Scope::Marker(..) | Scope::Next(..), Effect::Always) => {
                return format!("disabled by control rule {}", earlier.source);
            }
            (Scope::Marker(marker, _), _) => within.push(marker.clone()),
            (Scope::Next(..), _) => uncertain = true,
            _ => {}
        }
    }
    if BUILT_IN.contains(&id) {
        return "carried by the transaction builder".into();
    }
    if NOT_CARRIED.contains(&id) {
        return "not carried: exempts a web server's own loopback probes".into();
    }
    let effect = match decided(chain, options) {
        Some(false) => return "resolved at import: never applies".into(),
        _ if uncertain => Effect::Unknown,
        Some(true) => Effect::Always,
        None => {
            let links: Result<Vec<Link>, String> =
                chain.iter().map(|s| link(s, phase, data)).collect();
            let plain = chain.iter().flat_map(|s| &s.actions).all(|(name, _)| {
                matches!(
                    name.as_str(),
                    "id" | "phase"
                        | "pass"
                        | "nolog"
                        | "noauditlog"
                        | "t"
                        | "tag"
                        | "ver"
                        | "msg"
                        | "chain"
                        | "ctl"
                        | "skip"
                        | "skipAfter"
                )
            });
            match links {
                Ok(links) if plain => Effect::When(links),
                _ => Effect::Unknown,
            }
        }
    };
    let mut add = |scope| {
        controls.push(Control {
            source: id,
            scope,
            effect: effect.clone(),
            within: within.clone(),
        })
    };
    for (name, value) in chain.iter().flat_map(|s| &s.actions) {
        match (name.as_str(), value.split_once('=')) {
            ("skipAfter", _) => add(Scope::Marker(value.clone(), phase)),
            ("skip", _) => match value.parse() {
                Ok(count) => add(Scope::Next(count, phase)),
                Err(_) => add(Scope::Tag("OWASP_CRS".into())),
            },
            ("ctl", Some(("ruleRemoveByTag", tag))) => add(Scope::Tag(tag.into())),
            ("ctl", Some(("ruleRemoveTargetByTag", target))) => {
                let (tag, target) = target.split_once(';').unwrap_or((target, ""));
                let variable = selector(target, 4)
                    .or_else(|_| selector(target, 2))
                    .ok()
                    .filter(|(excluded, found)| !excluded && !found.count && found.key.is_none())
                    .map(|(_, found)| found.variable);
                add(Scope::Target(tag.into(), variable));
            }
            ("ctl", Some(("auditEngine" | "auditLogParts", _))) => {}
            // An unknown control could change any rule.
            ("ctl", _) => add(Scope::Tag("OWASP_CRS".into())),
            _ => {}
        }
    }
    match effect {
        Effect::Always => "resolved at import: always applies",
        Effect::When(_) => "carried as a condition of the rules it covers",
        Effect::Unknown => "not translated: the rules it covers are skipped",
    }
    .into()
}

/// Applies earlier control rules to a translated rule.
fn constrain(mut rule: Rule, tags: &[&str], controls: &[Control]) -> Result<Rule, String> {
    for control in controls {
        let covered = match &control.scope {
            Scope::Marker(_, phase) | Scope::Next(_, phase) => *phase == rule.phase,
            Scope::Tag(tag) => tags.contains(&tag.as_str()),
            Scope::Target(tag, variable) => {
                tags.contains(&tag.as_str())
                    && rule
                        .links
                        .iter()
                        .flat_map(|l| &l.include)
                        .any(|s| match variable {
                            Some(variable) => s.variable == *variable,
                            None => true,
                        })
            }
        };
        if !covered {
            continue;
        }
        let source = control.source;
        match (&control.scope, &control.effect) {
            (_, Effect::Unknown) | (Scope::Target(_, None), _) => {
                return Err(format!("depends on untranslated control rule {source}"));
            }
            (Scope::Target(_, Some(variable)), Effect::Always) => {
                for link in &mut rule.links {
                    link.include.retain(|s| s.variable != *variable);
                    if link.include.is_empty() {
                        return Err(format!("no target left after control rule {source}"));
                    }
                }
            }
            (Scope::Target(_, Some(variable)), Effect::When(when)) => {
                for link in &mut rule.links {
                    if link.include.iter().any(|s| s.variable == *variable) {
                        link.removals.push(Removal {
                            variable: *variable,
                            when: when.clone(),
                        });
                    }
                }
            }
            (_, Effect::Always) => return Err(format!("disabled by control rule {source}")),
            (_, Effect::When(when)) => rule.unless.push(when.clone()),
        }
    }
    Ok(rule)
}

/// Translates rule files in order. `data` returns the text of a phrase file
/// named by a rule, given the rule file name and the phrase file name.
pub fn compile(
    files: &[(String, String)],
    data: &dyn Fn(&str, &str) -> Option<String>,
    options: Options,
) -> Report {
    let mut report = Report {
        xml_attributes: options.xml_attributes,
        program: Program {
            inbound: NonZeroU32::new(5).unwrap(),
            outbound: NonZeroU32::new(4).unwrap(),
            rules: vec![],
        },
        entries: vec![],
    };
    let mut seen = HashSet::new();
    let mut controls: Vec<Control> = Vec::new();
    for (name, text) in files {
        let entry = |line, id, phase, outcome| Entry {
            file: name.clone(),
            line,
            id,
            phase,
            outcome,
        };
        let skipped = |reason: String| Outcome::Skipped { reason };
        let mut chain: Vec<Statement> = Vec::new();
        let mut lines = text.lines().enumerate();
        while let Some((index, line)) = lines.next() {
            let mut directive = line.trim().to_owned();
            if directive.is_empty() || directive.starts_with('#') {
                continue;
            }
            while directive.ends_with('\\') {
                let Some((_, next)) = lines.next() else { break };
                directive.pop();
                directive.push_str(next.trim());
            }
            let line = index + 1;
            let Some(rest) = directive.strip_prefix("SecRule ") else {
                chain.clear();
                if let Some(marker) = directive.strip_prefix("SecMarker ") {
                    let marker = marker.trim().trim_matches(['"', '\'']);
                    controls.retain(|c| !matches!(&c.scope, Scope::Marker(m, _) if m == marker));
                    // Past this point an enclosed control rule may not have run.
                    for control in &mut controls {
                        if control.within.iter().any(|m| m == marker) {
                            control.effect = Effect::Unknown;
                        }
                    }
                }
                let outcome = skipped("non-rule directive".into());
                report.entries.push(entry(line, None, None, outcome));
                continue;
            };
            let statement = match statement(rest, line) {
                Ok(statement) => statement,
                Err(reason) => {
                    chain.clear();
                    let outcome = skipped(reason.into());
                    report.entries.push(entry(line, None, None, outcome));
                    continue;
                }
            };
            let more = statement.has("chain");
            chain.push(statement);
            if more {
                continue;
            }
            let rule = std::mem::take(&mut chain);
            let head = &rule[0];
            let id = head.value("id").and_then(|v| v.parse::<NonZeroU32>().ok());
            let phase = head.value("phase").and_then(|v| v.parse::<u8>().ok());
            let Some(id) = id.filter(|id| seen.insert(*id)) else {
                let reason = if id.is_some() {
                    "duplicate rule ID"
                } else {
                    "missing or invalid rule ID"
                };
                let outcome = skipped(reason.into());
                report.entries.push(entry(head.line, id, phase, outcome));
                continue;
            };
            let effective = phase.unwrap_or(2);
            let before = controls.len();
            let acts = |name: &str| rule.iter().any(|s| s.has(name));
            let controlling = acts("ctl") || acts("skip") || acts("skipAfter");
            let outcome = if controlling && !head.has("block") {
                let load = |file: &str| data(name, file);
                let effect = control(id.get(), effective, &rule, options, &load, &mut controls);
                Outcome::Control { effect }
            } else {
                let tags: Vec<&str> = head
                    .actions
                    .iter()
                    .filter(|(name, _)| name == "tag")
                    .map(|(_, value)| value.as_str())
                    .collect();
                let result = translate(id, phase, &rule, &|file| data(name, file))
                    .and_then(|rule| constrain(rule, &tags, &controls));
                if controlling {
                    // A scoring rule that also skips later rules when it matches.
                    let effect = match &result {
                        Ok(found) if found.unless.is_empty() => Effect::When(found.links.clone()),
                        _ => Effect::Unknown,
                    };
                    for (action, value) in rule.iter().flat_map(|s| &s.actions) {
                        let scope = match action.as_str() {
                            "skipAfter" => Scope::Marker(value.clone(), effective),
                            _ => continue,
                        };
                        controls.push(Control {
                            source: id.get(),
                            scope,
                            effect: effect.clone(),
                            within: vec![],
                        });
                    }
                }
                match result {
                    Ok(rule) => {
                        report.program.rules.push(rule);
                        Outcome::Translated
                    }
                    Err(reason) => skipped(reason),
                }
            };
            report
                .entries
                .push(entry(head.line, Some(id), phase, outcome));
            // A counted skip covers the rules after the one that set it.
            let mut position = 0;
            controls.retain_mut(|control| {
                position += 1;
                match &mut control.scope {
                    Scope::Next(left, phase) if position <= before && *phase == effective => {
                        *left -= 1;
                        *left > 0
                    }
                    _ => true,
                }
            });
        }
    }
    report
}

/// Reads a double quoted string. Only `\"` is an escape at this level.
fn quoted(input: &str) -> Option<(String, &str)> {
    let mut out = String::new();
    let mut chars = input.strip_prefix('"')?.char_indices().peekable();
    while let Some((at, c)) = chars.next() {
        match c {
            '\\' if chars.peek().is_some_and(|(_, next)| *next == '"') => {
                out.push('"');
                chars.next();
            }
            '"' => return Some((out, &input[at + 2..])),
            other => out.push(other),
        }
    }
    None
}

fn statement(rest: &str, line: usize) -> Result<Statement, &'static str> {
    let rest = rest.trim_start();
    let end = rest.find(char::is_whitespace).ok_or("missing operator")?;
    let variables = rest[..end].to_string();
    let (operator, rest) = quoted(rest[end..].trim_start()).ok_or("missing operator")?;
    let rest = rest.trim_start();
    let list = if rest.is_empty() {
        String::new()
    } else {
        let (list, tail) = quoted(rest).ok_or("unterminated actions")?;
        if !tail.trim().is_empty() {
            return Err("text after actions");
        }
        list
    };
    Ok(Statement {
        line,
        variables,
        operator,
        actions: actions(&list)?,
    })
}

/// Splits `name:value` pairs on commas outside single quotes.
fn actions(list: &str) -> Result<Vec<(String, String)>, &'static str> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut quote = false;
    let mut chars = list.chars();
    let mut flush = |current: &mut String| {
        let text = current.trim();
        if !text.is_empty() {
            let (name, value) = text.split_once(':').unwrap_or((text, ""));
            out.push((name.trim().to_string(), value.trim().to_string()));
        }
        current.clear();
    };
    while let Some(c) = chars.next() {
        match c {
            '\\' if quote => {
                current.push(c);
                current.extend(chars.next());
            }
            '\'' => quote = !quote,
            ',' if !quote => flush(&mut current),
            other => current.push(other),
        }
    }
    if quote {
        return Err("ambiguous quoting");
    }
    flush(&mut current);
    Ok(out)
}

/// Splits on `|` outside a `/expression/` key.
fn targets(list: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let (mut start, mut in_key, mut previous) = (0, false, '|');
    for (at, c) in list.char_indices() {
        match c {
            '/' if !in_key && previous == ':' && !list[start..].starts_with("XML:") => {
                in_key = true
            }
            '/' if in_key && previous != '\\' => in_key = false,
            '|' if !in_key => {
                out.push(&list[start..at]);
                start = at + 1;
            }
            _ => {}
        }
        previous = c;
    }
    out.push(&list[start..]);
    out
}

fn variable(name: &str) -> Option<Variable> {
    Some(match name {
        "ARGS" => Variable::Args,
        "ARGS_NAMES" => Variable::ArgsNames,
        "ARGS_GET" => Variable::ArgsGet,
        "ARGS_GET_NAMES" => Variable::ArgsGetNames,
        "REQUEST_COOKIES" => Variable::RequestCookies,
        "REQUEST_COOKIES_NAMES" => Variable::RequestCookiesNames,
        "REQUEST_HEADERS" => Variable::RequestHeaders,
        "REQUEST_HEADERS_NAMES" => Variable::RequestHeadersNames,
        "REQUEST_FILENAME" => Variable::RequestFilename,
        "REQUEST_BASENAME" => Variable::RequestBasename,
        "REQUEST_URI" => Variable::RequestUri,
        "REQUEST_URI_RAW" => Variable::RequestUriRaw,
        "REQUEST_LINE" => Variable::RequestLine,
        "REQUEST_METHOD" => Variable::RequestMethod,
        "REQUEST_PROTOCOL" => Variable::RequestProtocol,
        "QUERY_STRING" => Variable::QueryString,
        "REQUEST_BODY" => Variable::RequestBody,
        "REQBODY_PROCESSOR" => Variable::ReqbodyProcessor,
        "RESPONSE_STATUS" => Variable::ResponseStatus,
        "RESPONSE_HEADERS" => Variable::ResponseHeaders,
        "RESPONSE_BODY" => Variable::ResponseBody,
        _ => return None,
    })
}

/// Rewrites escapes that the Rust expression syntax reads differently.
/// `\<` and `\>` are literal characters in the source dialect, and a braced
/// code below 256 is one byte.
fn expression(source: &str) -> Pattern {
    let mut out = String::with_capacity(source.len());
    let mut rest = source;
    while let Some(at) = rest.find('\\') {
        out.push_str(&rest[..at]);
        let tail = &rest[at + 1..];
        let braced = tail
            .strip_prefix("x{")
            .and_then(|t| t.split_once('}'))
            .filter(|(digits, _)| !digits.is_empty() && digits.len() <= 2)
            .filter(|(digits, _)| digits.bytes().all(|b| b.is_ascii_hexdigit()));
        match (braced, tail.chars().next()) {
            (Some((digits, after)), _) => {
                out.push_str(&format!("\\x{digits:0>2}"));
                rest = after;
            }
            (None, Some(literal @ ('<' | '>' | '_'))) => {
                out.push(literal);
                rest = &tail[1..];
            }
            (None, Some(other)) => {
                out.push('\\');
                out.push(other);
                rest = &tail[other.len_utf8()..];
            }
            (None, None) => {
                out.push('\\');
                rest = tail;
            }
        }
    }
    out.push_str(rest);
    Pattern { source: out }
}

fn selector(text: &str, phase: u8) -> Result<(bool, Selector), String> {
    let (excluded, text) = match text.strip_prefix('!') {
        Some(rest) => (true, rest),
        None => (false, text),
    };
    let (count, text) = match text.strip_prefix('&') {
        Some(rest) => (true, rest),
        None => (false, text),
    };
    let (name, key) = match text.split_once(':') {
        Some((name, key)) => (name, Some(key)),
        None => (text, None),
    };
    let plain = |variable, key| Selector {
        variable,
        key,
        count,
    };
    let unsupported = || format!("unsupported variable {name}");
    let found = if name == "XML" {
        match key {
            Some("/*") => plain(Variable::XmlText, None),
            Some("//@*") => plain(Variable::XmlAttributes, None),
            _ => return Err("unsupported XML selector".into()),
        }
    } else {
        let variable = variable(name).ok_or_else(unsupported)?;
        let key = match key {
            None => None,
            Some(_) if !variable.is_keyed() => return Err(unsupported()),
            Some(key) if key.len() > 1 && key.starts_with('/') && key.ends_with('/') => {
                Some(Key::Pattern(expression(&key[1..key.len() - 1])))
            }
            Some(key) if key.is_empty() || key.contains(['/', '\'', '"']) => {
                return Err("unsupported selector key".into());
            }
            Some(key) => Some(Key::Name(key.to_ascii_lowercase())),
        };
        plain(variable, key)
    };
    let response = found.variable.is_response();
    let allowed = match phase {
        1 => !response && !found.variable.needs_body(),
        2 => !response,
        3 => response && !found.variable.needs_body(),
        _ => response,
    };
    if !allowed {
        return Err(format!("variable {name} outside phase {phase}"));
    }
    Ok((excluded, found))
}

fn number(operand: &str) -> Result<i64, String> {
    operand
        .trim()
        .parse()
        .map_err(|_| "unsupported numeric operand".to_string())
}

fn byte_ranges(operand: &str) -> Result<Vec<(u8, u8)>, String> {
    operand
        .split(',')
        .map(|part| {
            let (low, high) = part
                .trim()
                .split_once('-')
                .unwrap_or((part.trim(), part.trim()));
            match (low.parse(), high.parse()) {
                (Ok(low), Ok(high)) if low <= high => Ok((low, high)),
                _ => Err("unsupported byte range".to_string()),
            }
        })
        .collect()
}

fn operator(text: &str, data: &dyn Fn(&str) -> Option<String>) -> Result<(bool, Operator), String> {
    let (negated, text) = match text.strip_prefix('!') {
        Some(rest) => (true, rest),
        None => (false, text),
    };
    let (name, operand) = if text.starts_with('@') {
        text.split_once(' ').unwrap_or((text, ""))
    } else {
        ("@rx", text)
    };
    if operand.contains("%{") {
        return Err("macro in operand".into());
    }
    let text = || operand.to_string();
    let found = match name {
        "@rx" => Operator::Rx(expression(operand)),
        "@pm" => Operator::Pm(operand.split_whitespace().map(Into::into).collect()),
        "@pmFromFile" | "@pmf" => {
            let file = operand.trim();
            let content = data(file).ok_or_else(|| format!("missing phrase file {file}"))?;
            Operator::Pm(
                content
                    .lines()
                    .map(str::trim)
                    .filter(|line| !line.is_empty() && !line.starts_with('#'))
                    .map(Into::into)
                    .collect(),
            )
        }
        "@streq" => Operator::Streq(text()),
        "@contains" => Operator::Contains(text()),
        "@beginsWith" => Operator::BeginsWith(text()),
        "@endsWith" => Operator::EndsWith(text()),
        "@within" => Operator::Within(text()),
        "@eq" => Operator::Eq(number(operand)?),
        "@gt" => Operator::Gt(number(operand)?),
        "@ge" => Operator::Ge(number(operand)?),
        "@lt" => Operator::Lt(number(operand)?),
        "@le" => Operator::Le(number(operand)?),
        "@validateByteRange" => Operator::ValidateByteRange(byte_ranges(operand)?),
        "@validateUtf8Encoding" => Operator::ValidateUtf8Encoding,
        "@detectSQLi" | "@detectXSS" => return Err("tokenizer parity pending".into()),
        other => return Err(format!("unsupported operator {other}")),
    };
    if matches!(&found, Operator::Pm(phrases) if phrases.is_empty()) {
        return Err("empty phrase list".into());
    }
    Ok((negated, found))
}

/// Builds the condition of one directive. Score and control actions are
/// checked by the caller.
fn link(
    statement: &Statement,
    phase: u8,
    data: &dyn Fn(&str) -> Option<String>,
) -> Result<Link, String> {
    let mut transforms = Vec::new();
    for (name, value) in &statement.actions {
        match (name.as_str(), value.as_str()) {
            ("t", "none") => transforms.clear(),
            ("t", other) => transforms.push(
                Transform::from_seclang(other)
                    .ok_or_else(|| format!("unsupported transformation {other}"))?,
            ),
            _ => {}
        }
    }
    let mut include = Vec::new();
    let mut exclude = Vec::new();
    for target in targets(&statement.variables) {
        let (excluded, selector) = selector(target, phase)?;
        if excluded && selector.count {
            return Err("unsupported selector".into());
        }
        if excluded {
            exclude.push(selector);
        } else {
            include.push(selector);
        }
    }
    if include.is_empty() {
        return Err("missing target".into());
    }
    let (negated, operator) = operator(&statement.operator, data)?;
    Ok(Link {
        include,
        exclude,
        transforms,
        operator,
        negated,
        multi_match: statement.has("multiMatch"),
        removals: vec![],
    })
}

fn translate(
    id: NonZeroU32,
    phase: Option<u8>,
    chain: &[Statement],
    data: &dyn Fn(&str) -> Option<String>,
) -> Result<Rule, String> {
    let head = &chain[0];
    let phase = phase
        .filter(|p| (1..=4).contains(p))
        .ok_or("unsupported phase")?;
    let level = |(name, value): &(String, String)| name == "tag" && value == "paranoia-level/1";
    if !head.actions.iter().any(level) {
        return Err("outside explicit PL1".into());
    }
    if !head.has("block") {
        return Err("requires block".into());
    }
    let (severity, points) = match head.value("severity") {
        Some("CRITICAL") => ("critical", 5),
        Some("ERROR") => ("error", 4),
        Some("WARNING") => ("warning", 3),
        Some("NOTICE") => ("notice", 2),
        _ => return Err("unsupported severity".into()),
    };
    let direction = if phase <= 2 { "inbound" } else { "outbound" };
    let update = format!("tx.{direction}_anomaly_score_pl1=+%{{tx.{severity}_anomaly_score}}");
    let mut links = Vec::with_capacity(chain.len());
    let mut scored = false;
    for (index, statement) in chain.iter().enumerate() {
        let last = index + 1 == chain.len();
        for (name, value) in &statement.actions {
            match name.as_str() {
                "id" | "phase" | "block" | "severity" | "ver" | "rev" | "log" if index == 0 => {}
                "msg" | "logdata" | "tag" | "capture" | "multiMatch" | "chain" | "t" => {}
                // The caller turns a skip on match into conditions of later rules.
                "skipAfter" if last => {}
                "setvar" if *value == update => {
                    if scored || !last {
                        return Err("score update before the end of the rule".into());
                    }
                    scored = true;
                }
                "setvar" => {
                    let reporting = REPORTING_SCORES.iter().any(|category| {
                        value
                            .strip_prefix("tx.")
                            .and_then(|v| v.strip_prefix(category))
                            .and_then(|v| v.strip_prefix("_score=+%{tx."))
                            .and_then(|v| v.strip_suffix("_anomaly_score}"))
                            .is_some_and(|v| v == severity)
                    });
                    if !reporting {
                        return Err("unsupported variable update".into());
                    }
                }
                other => return Err(format!("unsupported action {other}")),
            }
        }
        links.push(link(statement, phase, data)?);
    }
    if !scored {
        return Err("unsupported score update".into());
    }
    let rule = Rule {
        id,
        phase,
        links,
        unless: vec![],
        points: NonZeroU32::new(points).unwrap(),
    };
    let check = Program {
        inbound: NonZeroU32::MIN,
        outbound: NonZeroU32::MIN,
        rules: vec![rule.clone()],
    };
    check
        .prepare()
        .map_err(|_| "unsupported or oversized expression")?;
    Ok(rule)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn directive_parts_are_split_at_the_right_quotes() {
        let parsed = statement(
            r#"ARGS|!ARGS:/a|b/|&REQUEST_HEADERS:Host "@rx a\"b\\d" "id:1,msg:'x, \'y\'',t:none,chain""#,
            7,
        )
        .unwrap();
        assert_eq!(parsed.operator, r#"@rx a"b\\d"#);
        assert_eq!(parsed.value("msg"), Some(r"x, \'y\'"));
        assert!(parsed.has("chain"));
        assert_eq!(
            targets(&parsed.variables),
            ["ARGS", "!ARGS:/a|b/", "&REQUEST_HEADERS:Host"]
        );
        assert_eq!(
            targets("XML:/*|XML://@*|ARGS"),
            ["XML:/*", "XML://@*", "ARGS"]
        );
        assert!(statement(r#"ARGS "a" "id:1,msg:'open""#, 1).is_err());
        assert!(statement(r#"ARGS "a"#, 1).is_err());
        assert!(statement(r#"ARGS "a" "id:1" extra"#, 1).is_err());
    }

    #[test]
    fn expressions_keep_literal_angle_brackets() {
        assert_eq!(expression(r"\<a\>\_\\<\d").source, r"<a>_\\<\d");
        assert_eq!(
            expression(r"[\x7f-\x{ff}]\x{9}\x{100}\").source,
            r"[\x7f-\xff]\x09\x{100}\"
        );
    }

    #[test]
    fn byte_ranges_are_validated() {
        assert_eq!(byte_ranges("1-255").unwrap(), [(1, 255)]);
        assert_eq!(byte_ranges("9, 32-126").unwrap(), [(9, 9), (32, 126)]);
        assert!(byte_ranges("300").is_err());
        assert!(byte_ranges("9-1").is_err());
    }
}
