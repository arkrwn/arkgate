//! Conservative translation of SecLang rules with stock CRS score weights.
//!
//! A rule is translated only when every part of it can be represented.
//! Anything else is skipped as a whole and reported with a reason.
//!
//! Control rules that skip rules or remove targets are resolved here. A
//! condition on a known setting is decided at import. A condition on the
//! request becomes a condition of each rule it affects. A control rule that
//! cannot be read causes every rule it could affect to be skipped.
//!
//! `SecRuleUpdateTargetById` takes targets away from a rule that was
//! translated before it. A directive that cannot be applied is reported and
//! leaves its rule as strict as it was.
use super::{Entry, Outcome, Program, Report};
use arkgate_engine::crs::{Flow, Gather, MAX_LEVEL, Piece, Removal};
use arkgate_engine::{
    crs::{Key, Link, Operator, Rule, Selector, Transform, Variable},
    ir::Pattern,
};
use std::{
    collections::{HashMap, HashSet},
    num::NonZeroU32,
};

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
#[derive(Clone)]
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
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Options {
    /// Keep `XML://@*` on attack rules, as `tx.crs_xml_attr_inspect=1` does.
    pub xml_attributes: bool,
    /// The highest paranoia level to translate, 1 to [`MAX_LEVEL`]. A rule
    /// above it is skipped. With any other value no rule is translated.
    pub paranoia_level: u8,
    /// Setup values that stock CRS leaves unset.
    pub setup: Setup,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            xml_attributes: false,
            paranoia_level: 1,
            setup: Setup::default(),
        }
    }
}

/// The setup values that switch on rules which stock CRS leaves off: the
/// limits on arguments and uploads and the check of UTF-8. Each is a whole
/// number from 1 to [`Setup::MAX`]. A rule that reads a value that is not
/// set stays skipped, as it is in stock CRS.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Setup {
    values: [Option<u32>; Setup::NAMES.len()],
}

impl Setup {
    /// The setup variables that can be given, in lowercase.
    pub const NAMES: [&'static str; 7] = [
        "arg_name_length",
        "arg_length",
        "total_arg_length",
        "max_num_args",
        "max_file_size",
        "combined_file_sizes",
        "crs_validate_utf8_encoding",
    ];

    /// The largest value that is accepted.
    pub const MAX: u32 = i32::MAX as u32;

    /// Sets one value from `name=value`. The name is not case sensitive.
    /// `crs_validate_utf8_encoding` takes only 1.
    pub fn set(&mut self, pair: &str) -> Result<(), String> {
        let (name, value) = pair
            .split_once('=')
            .ok_or_else(|| format!("expected NAME=VALUE, got {pair:?}"))?;
        let name = name.trim().to_ascii_lowercase();
        let at = Self::NAMES
            .iter()
            .position(|known| *known == name)
            .ok_or_else(|| format!("unknown setup value {name:?}"))?;
        let value: u32 = value
            .trim()
            .parse()
            .ok()
            .filter(|v| (1..=Self::MAX).contains(v))
            .ok_or_else(|| {
                format!(
                    "the value of {name} must be a whole number from 1 to {}",
                    Self::MAX
                )
            })?;
        if Self::NAMES[at] == "crs_validate_utf8_encoding" && value != 1 {
            return Err("crs_validate_utf8_encoding takes only 1".into());
        }
        self.values[at] = Some(value);
        Ok(())
    }

    /// The value of a setup variable by lowercase name, when it is set.
    fn get(&self, name: &str) -> Option<u32> {
        let at = Self::NAMES.iter().position(|known| *known == name)?;
        self.values[at]
    }

    /// The values that are set, as `name=value`, for the report.
    pub fn described(&self) -> Vec<String> {
        Self::NAMES
            .iter()
            .zip(&self.values)
            .filter_map(|(name, value)| value.map(|v| format!("{name}={v}")))
            .collect()
    }
}

/// Control rules whose effect is part of the transaction builder.
const BUILT_IN: [u32; 4] = [901340, 901350, 901360, 901370];

/// Control rules that exempt a web server's own loopback probes.
const NOT_CARRIED: [u32; 2] = [905100, 905110];

/// The setup value whose default list two built in rules extend at run time.
const CONTENT_TYPES: &str = "allowed_request_content_type";

/// What the importer has learned from earlier directives.
struct Context<'a> {
    data: &'a dyn Fn(&str) -> Option<String>,
    /// Default setup values by lowercase name, from the initialization rules.
    settings: &'a HashMap<String, String>,
    /// Requests whose media type the built in rules add to the allowed list.
    exemptions: &'a [Vec<Link>],
    /// Variables that an earlier rule fills from each of its matches, by
    /// lowercase name, with the condition that fills them.
    producers: &'a [(String, Link)],
}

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
        "detection_paranoia_level" => i64::from(options.paranoia_level),
        "sampling_percentage" => 100,
        "enforce_bodyproc_urlencoded" | "early_blocking" | "crs_skip_response_analysis" => 0,
        "crs_xml_attr_inspect" => i64::from(options.xml_attributes),
        _ => return None,
    };
    let value = if count { 1 } else { value };
    holds(value, &only.operator)
}

/// Tests a number against a numeric operator with a fixed operand.
fn holds(value: i64, operator: &str) -> Option<bool> {
    let (negated, text) = match operator.strip_prefix('!') {
        Some(rest) => (true, rest),
        None => (false, operator),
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

/// A first condition on a setup value that is known at import is decided
/// here. When it holds, it is dropped from the chain and its actions move to
/// the condition after it, so that the rule reads as if it had one condition
/// fewer. The value comes from the setup of the import or from the default
/// of the initialization rules. Anything else is left as it is.
fn settled(
    chain: &[Statement],
    setup: &Setup,
    settings: &HashMap<String, String>,
) -> Option<Vec<Statement>> {
    let known = || -> Option<bool> {
        let head = chain.first().filter(|_| chain.len() > 1)?;
        let (count, target) = match head.variables.strip_prefix('&') {
            Some(rest) => (true, rest),
            None => (false, head.variables.as_str()),
        };
        let name = target.get(..3).filter(|p| p.eq_ignore_ascii_case("TX:"))?;
        let name = target[name.len()..].to_ascii_lowercase();
        let value = match (setup.get(&name), count) {
            (Some(_), true) => 1,
            (Some(value), false) => i64::from(value),
            (None, true) => return None,
            (None, false) => settings.get(&name)?.parse().ok()?,
        };
        holds(value, &head.operator)
    };
    if known() != Some(true) {
        return None;
    }
    let (head, rest) = chain.split_first()?;
    let mut out = rest.to_vec();
    let next = out.first_mut()?;
    let mut actions: Vec<(String, String)> = head
        .actions
        .iter()
        .filter(|(name, _)| name != "chain" && name != "t")
        .cloned()
        .collect();
    actions.append(&mut next.actions);
    next.actions = actions;
    next.line = head.line;
    Some(out)
}

/// Registers what a control rule does and describes it for the report.
fn control(
    id: u32,
    phase: u8,
    chain: &[Statement],
    options: Options,
    ctx: &Context,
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
            let links = conditions(chain, phase, ctx);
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
        paranoia_level: options.paranoia_level,
        setup: options.setup.described(),
        program: Program {
            inbound: NonZeroU32::new(5).unwrap(),
            outbound: NonZeroU32::new(4).unwrap(),
            rules: vec![],
        },
        entries: vec![],
    };
    let mut seen = HashSet::new();
    let mut controls: Vec<Control> = Vec::new();
    let mut settings: HashMap<String, String> = HashMap::new();
    // A value that the import was given wins over the default of the setup rules.
    for name in Setup::NAMES {
        if let Some(value) = options.setup.get(name) {
            settings.insert(name.to_string(), value.to_string());
        }
    }
    let mut exemptions: Vec<Vec<Link>> = Vec::new();
    let mut producers: Vec<(String, Link)> = Vec::new();
    // Where the first condition of each translated rule sits in its links.
    let mut heads: HashMap<u32, usize> = HashMap::new();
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
                if let Some(update) = directive.strip_prefix("SecRuleUpdateTargetById ") {
                    let outcome = match update_targets(update, &mut report.program.rules, &heads) {
                        Ok(effect) => Outcome::Control { effect },
                        Err(reason) => skipped(reason),
                    };
                    report.entries.push(entry(line, None, None, outcome));
                    continue;
                }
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
            // `&TX:name "@eq 0"` with `setvar:tx.name=value` sets a default.
            if let [only] = rule.as_slice()
                && let Some(name) = only.variables.strip_prefix("&TX:")
                && only.operator == "@eq 0"
            {
                for (action, value) in &only.actions {
                    if let Some((target, default)) = value.split_once('=')
                        && action == "setvar"
                        && target.eq_ignore_ascii_case(&format!("tx.{name}"))
                        && !default.contains("%{")
                    {
                        settings
                            .entry(name.to_ascii_lowercase())
                            .or_insert_with(|| default.to_string());
                    }
                }
            }
            let load = |file: &str| data(name, file);
            let ctx = Context {
                data: &load,
                settings: &settings,
                exemptions: &exemptions,
                producers: &producers,
            };
            // Two built in rules extend the allowed media types for a request.
            if matches!(id.get(), 901360 | 901370)
                && let Ok(links) = conditions(&rule, effective, &ctx)
            {
                let outcome = Outcome::Control {
                    effect: "carried by the transaction builder".into(),
                };
                report
                    .entries
                    .push(entry(head.line, Some(id), phase, outcome));
                exemptions.push(links);
                continue;
            }
            let acts = |name: &str| rule.iter().any(|s| s.has(name));
            let controlling = acts("ctl") || acts("skip") || acts("skipAfter");
            let outcome = if controlling && !head.has("block") {
                let effect = control(id.get(), effective, &rule, options, &ctx, &mut controls);
                Outcome::Control { effect }
            } else {
                let tags: Vec<&str> = head
                    .actions
                    .iter()
                    .filter(|(name, _)| name == "tag")
                    .map(|(_, value)| value.as_str())
                    .collect();
                let merged = settled(&rule, &options.setup, &settings);
                let result = translate(
                    id,
                    phase,
                    merged.as_deref().unwrap_or(&rule),
                    &ctx,
                    options.paranoia_level,
                )
                .and_then(|rule| constrain(rule, &tags, &controls));
                // A rule that only fills a variable from its matches. A later
                // rule that reads the variable gets this condition in front.
                let alone = |built: &Built| built.needs.is_none() && built.producer.is_none();
                let filled = match rule.as_slice() {
                    [only] if only.has("pass") => exposed(only)
                        .zip(link(only, effective, &ctx, &[]).ok())
                        .filter(|(_, built)| alone(built)),
                    _ => None,
                };
                // A rule that counts its matches for each entry name.
                let counted = match rule.as_slice() {
                    [only] if only.has("pass") => counter(only)
                        .zip(link(only, effective, &ctx, &[]).ok())
                        .filter(|(_, built)| alone(built)),
                    _ => None,
                };
                let produced = filled
                    .map(|((name, pieces), built)| {
                        let mut link = built.link;
                        link.derive = pieces;
                        if per_entry(&name) {
                            link.flow.gather = Gather::Keyed;
                        }
                        (name, link)
                    })
                    .or_else(|| {
                        counted.map(|(name, built)| {
                            let mut link = built.link;
                            link.flow.gather = Gather::Count;
                            (name, link)
                        })
                    });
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
                let statements = merged.as_ref().map_or(rule.len(), Vec::len);
                match result {
                    Ok(rule) => {
                        // A condition of an earlier rule may stand in front.
                        heads.insert(id.get(), rule.links.len() - statements);
                        report.program.rules.push(rule);
                        Outcome::Translated
                    }
                    Err(reason) => {
                        producers.extend(produced);
                        skipped(reason)
                    }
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

/// Applies one `SecRuleUpdateTargetById` directive to a translated rule and
/// describes the change. Only exclusions are read. They go to the first
/// condition of the rule, as in the reference engines.
fn update_targets(
    text: &str,
    rules: &mut [Rule],
    heads: &HashMap<u32, usize>,
) -> Result<String, String> {
    let unsupported = || "unsupported target update".to_string();
    let (id, rest) = text
        .trim()
        .split_once(char::is_whitespace)
        .ok_or_else(unsupported)?;
    let id: u32 = id.parse().map_err(|_| unsupported())?;
    let rest = rest.trim();
    let list = if rest.starts_with('"') {
        // A second quoted argument would replace a target.
        let (list, tail) = quoted(rest).ok_or_else(unsupported)?;
        if !tail.trim().is_empty() {
            return Err(unsupported());
        }
        list
    } else if rest.contains(char::is_whitespace) {
        return Err(unsupported());
    } else {
        rest.to_string()
    };
    let not_translated = || format!("rule {id} is not translated");
    let head = *heads.get(&id).ok_or_else(not_translated)?;
    let rule = rules
        .iter_mut()
        .find(|rule| rule.id.get() == id)
        .ok_or_else(not_translated)?;
    let mut added = Vec::new();
    for target in targets(&list) {
        if !target.starts_with('!') {
            return Err(unsupported());
        }
        let (_, found) = selector(target, rule.phase)?;
        if found.count {
            return Err(unsupported());
        }
        added.push(found);
    }
    // The key of an exclusion can be an expression. It has to compile.
    let probe = |excluded: &Selector| Rule {
        id: NonZeroU32::MIN,
        phase: rule.phase,
        links: vec![Link {
            include: vec![Selector {
                variable: excluded.variable,
                key: None,
                count: false,
            }],
            exclude: vec![excluded.clone()],
            transforms: vec![],
            operator: Operator::UnconditionalMatch,
            negated: false,
            multi_match: false,
            removals: vec![],
            derive: vec![],
            operand_header: None,
            required: vec![],
            flow: Flow::default(),
        }],
        unless: vec![],
        forces_request_body: false,
        points: NonZeroU32::MIN,
        level: 1,
    };
    let check = Program {
        inbound: NonZeroU32::MIN,
        outbound: NonZeroU32::MIN,
        rules: added.iter().map(probe).collect(),
    };
    check
        .prepare()
        .map_err(|_| "unsupported or oversized expression")?;
    let link = &mut rule.links[head];
    for found in added {
        if !link.exclude.contains(&found) {
            link.exclude.push(found);
        }
    }
    Ok(format!("removes {list} from rule {id}"))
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
        "REQUEST_BODY_LENGTH" => Variable::RequestBodyLength,
        "FILES" => Variable::Files,
        "FILES_NAMES" => Variable::FilesNames,
        "FILES_COMBINED_SIZE" => Variable::FilesCombinedSize,
        "ARGS_COMBINED_SIZE" => Variable::ArgsCombinedSize,
        "MULTIPART_PART_HEADERS" => Variable::MultipartPartHeaders,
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

/// A parsed operator with what its operand needed.
struct Operand {
    negated: bool,
    operator: Operator,
    /// The operand is the value of this request header.
    header: Option<String>,
    /// The operand is the value of the first argument with this name.
    arg: Option<String>,
    /// Literal text in front of the header or argument value.
    prefix: String,
    /// The operand is this capture group of the previous condition.
    group: Option<u8>,
    /// The operand used the allowed media type list.
    content_types: bool,
}

fn operator(text: &str, ctx: &Context) -> Result<Operand, String> {
    let (negated, text) = match text.strip_prefix('!') {
        Some(rest) => (true, rest),
        None => (false, text),
    };
    let (name, operand) = if text.starts_with('@') {
        text.split_once(' ').unwrap_or((text, ""))
    } else {
        ("@rx", text)
    };
    // A header or argument macro ends the operand, with literal text before
    // it at most. A capture macro is the whole operand. Setup macros expand
    // in place.
    let lower = operand.to_ascii_lowercase();
    let read = |kind: &str| -> Option<(String, String)> {
        let at = lower.rfind("%{")?;
        let name = lower[at + 2..].strip_suffix('}')?.strip_prefix(kind)?;
        let plain = !lower[..at].contains("%{") && !name.contains(['%', '{', '}']);
        (plain && !name.is_empty()).then(|| (operand[..at].to_string(), name.to_string()))
    };
    let (header, arg) = (read("request_headers."), read("args."));
    let group = lower
        .trim()
        .strip_prefix("%{tx.")
        .and_then(|rest| rest.strip_suffix('}'))
        .filter(|digit| digit.len() == 1)
        .and_then(|digit| digit.parse::<u8>().ok());
    let prefix = header
        .iter()
        .chain(&arg)
        .map(|(prefix, _)| prefix.clone())
        .next()
        .unwrap_or_default();
    let (header, arg) = (header.map(|(_, name)| name), arg.map(|(_, name)| name));
    let mut expanded = String::new();
    let mut content_types = false;
    let mut rest = if header.is_some() || arg.is_some() || group.is_some() {
        ""
    } else {
        operand
    };
    while let Some(at) = rest.find("%{") {
        expanded.push_str(&rest[..at]);
        let (macro_name, tail) = rest[at + 2..].split_once('}').ok_or("macro in operand")?;
        let setting = macro_name.to_ascii_lowercase();
        let value = setting
            .strip_prefix("tx.")
            .and_then(|name| ctx.settings.get(name).map(|value| (name, value)));
        let (setting, value) = value.ok_or("macro in operand")?;
        content_types |= setting == CONTENT_TYPES;
        expanded.push_str(value);
        rest = tail;
    }
    expanded.push_str(rest);
    let operand = expanded.as_str();
    let text = || operand.to_string();
    // The number is read from the capture when the operand is one.
    let numeric = |make: fn(i64) -> Operator| match group {
        Some(_) => Ok(make(0)),
        None => number(operand).map(make),
    };
    let found = match name {
        "@rx" => Operator::Rx(expression(operand)),
        "@pm" => Operator::Pm(operand.split_whitespace().map(Into::into).collect()),
        "@pmFromFile" | "@pmf" => {
            let file = operand.trim();
            let content = (ctx.data)(file).ok_or_else(|| format!("missing phrase file {file}"))?;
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
        "@eq" => numeric(Operator::Eq)?,
        "@gt" => numeric(Operator::Gt)?,
        "@ge" => numeric(Operator::Ge)?,
        "@lt" => numeric(Operator::Lt)?,
        "@le" => numeric(Operator::Le)?,
        "@validateByteRange" => Operator::ValidateByteRange(byte_ranges(operand)?),
        "@validateUtf8Encoding" => Operator::ValidateUtf8Encoding,
        "@unconditionalMatch" => Operator::UnconditionalMatch,
        "@validateUrlEncoding" => Operator::ValidateUrlEncoding,
        "@detectSQLi" => Operator::DetectSqli,
        "@detectXSS" => Operator::DetectXss,
        other => return Err(format!("unsupported operator {other}")),
    };
    if matches!(&found, Operator::Pm(phrases) if phrases.is_empty()) {
        return Err("empty phrase list".into());
    }
    let compares = matches!(
        found,
        Operator::Streq(_)
            | Operator::Contains(_)
            | Operator::BeginsWith(_)
            | Operator::EndsWith(_)
            | Operator::Within(_)
            | Operator::Eq(_)
            | Operator::Gt(_)
            | Operator::Ge(_)
            | Operator::Lt(_)
            | Operator::Le(_)
    );
    if group.is_some() && !compares {
        return Err("macro in operand".into());
    }
    Ok(Operand {
        negated,
        operator: found,
        header,
        arg,
        prefix,
        group,
        content_types,
    })
}

/// Reads `text %{tx.1} text` as literal parts and capture groups.
fn template(text: &str) -> Option<Vec<Piece>> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(at) = rest.find("%{") {
        if at > 0 {
            out.push(Piece::Text(rest[..at].to_string()));
        }
        let (name, tail) = rest[at + 2..].split_once('}')?;
        let name = name.to_ascii_lowercase();
        out.push(match name.strip_prefix("tx.") {
            Some(group) => Piece::Group(group.parse::<u8>().ok().filter(|g| *g <= 9)?),
            None if name == "matched_var" => Piece::Value,
            None => return None,
        });
        rest = tail;
    }
    if !rest.is_empty() {
        out.push(Piece::Text(rest.to_string()));
    }
    out.iter()
        .any(|piece| !matches!(piece, Piece::Text(_)))
        .then_some(out)
}

/// A `tx` variable that a directive fills from each match, as a lowercase
/// name and the value it stores. Capture groups need the `capture` action.
fn exposed(statement: &Statement) -> Option<(String, Vec<Piece>)> {
    statement
        .actions
        .iter()
        .filter(|(name, _)| name == "setvar")
        .find_map(|(_, value)| {
            let (name, stored) = value.split_once('=')?;
            let name = name.to_ascii_lowercase().strip_prefix("tx.")?.to_string();
            let pieces = template(stored)?;
            let groups = pieces.iter().any(|p| matches!(p, Piece::Group(_)));
            (!groups || statement.has("capture")).then_some((name, pieces))
        })
}

/// True for `tx.counter=+1` when the counter only numbers another variable
/// that the same directive sets.
fn numbering(statement: &Statement, value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    let Some(counter) = lower.strip_suffix("=+1") else {
        return false;
    };
    let reference = format!("%{{{counter}}}");
    statement.actions.iter().any(|(name, other)| {
        name == "setvar"
            && other
                .to_ascii_lowercase()
                .split_once('=')
                .is_some_and(|(target, _)| target.contains(&reference))
    })
}

/// True when a `TX` key selects the variable `name`. An expression key is
/// read as a literal with an optional `^` and an optional trailing `*`.
fn selects(key: &str, name: &str) -> bool {
    let Some(body) = key.strip_prefix('/').and_then(|k| k.strip_suffix('/')) else {
        return key.eq_ignore_ascii_case(name);
    };
    let (anchored, body) = match body.strip_prefix('^') {
        Some(rest) => (true, rest),
        None => (false, body),
    };
    let word = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let end = body.find(|c| !word(c)).unwrap_or(body.len());
    let mut literal = body[..end].to_ascii_lowercase();
    match &body[end..] {
        "" | ".*" => {}
        // The star makes the character before it optional.
        "*" => drop(literal.pop()),
        _ => return false,
    }
    !literal.is_empty()
        && if anchored {
            name.starts_with(&literal)
        } else {
            name.contains(&literal)
        }
}

/// True when a variable name stands for one variable per entry that matched.
fn per_entry(name: &str) -> bool {
    name.contains("%{matched_var_name}")
}

/// True when a directive only passes on the capture group `key` that an
/// earlier directive of its chain made: it reads that group, changes nothing
/// about it, and matches it without negation.
fn passes_on(statement: &Statement, key: &str) -> bool {
    statement
        .variables
        .eq_ignore_ascii_case(&format!("TX:{key}"))
        && !statement.operator.starts_with('!')
        && !statement.has("multiMatch")
        && statement
            .actions
            .iter()
            .all(|(name, value)| name != "t" || value == "none")
}

/// What a `TX:key` target reads from the directives before it, as pieces
/// for the link before it to build, and whether they are gathered per entry.
fn derived(key: &str, before: &[Statement]) -> Option<(Vec<Piece>, bool)> {
    let previous = before.last()?;
    if let Ok(group) = key.parse::<u8>() {
        if group > 9 {
            return None;
        }
        if previous.has("capture") {
            return Some((vec![Piece::Group(group)], false));
        }
        // The capture of a directive further back, handed on unchanged.
        return passes_on(previous, key).then(|| (vec![Piece::Value], false));
    }
    let (name, stored) = exposed(previous)?;
    selects(key, &name).then(|| (stored, per_entry(&name)))
}

/// The variable that a directive counts per entry that matched, as a
/// lowercase name. Only a directive that does nothing else qualifies.
fn counter(statement: &Statement) -> Option<String> {
    let mut found = None;
    for (name, value) in &statement.actions {
        match name.as_str() {
            "id" | "phase" | "pass" | "nolog" | "noauditlog" | "t" | "tag" | "ver" | "rev"
            | "msg" => {}
            "setvar" if found.is_none() => {
                let lower = value.to_ascii_lowercase();
                let (target, step) = lower.strip_prefix("tx.")?.split_once('=')?;
                if step != "+1" || !per_entry(target) {
                    return None;
                }
                found = Some(target.to_string());
            }
            _ => return None,
        }
    }
    found
}

/// The condition of one directive, with the value it needs the previous
/// directive to hand on and whether it read the allowed media types.
struct Built {
    link: Link,
    needs: Option<Vec<Piece>>,
    /// The link before has to gather what it hands on per entry.
    keyed: bool,
    /// What the link before has to build as the operand of this one.
    needs_operand: Option<Vec<Piece>>,
    /// The condition of an earlier rule that fills the variable read here.
    producer: Option<Link>,
    content_types: bool,
}

/// Builds the condition of one directive. Score and control actions are
/// checked by the caller.
fn link(
    statement: &Statement,
    phase: u8,
    ctx: &Context,
    before: &[Statement],
) -> Result<Built, String> {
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
    let chained = |variable| Selector {
        variable,
        key: None,
        count: false,
    };
    let mut include = Vec::new();
    let mut exclude = Vec::new();
    let mut needs: Option<Vec<Piece>> = None;
    let mut keyed = false;
    let mut producer: Option<Link> = None;
    for target in targets(&statement.variables) {
        if let Some(key) = target.strip_prefix("TX:") {
            let unsupported = || "unsupported variable TX".to_string();
            if needs.is_some() || producer.is_some() {
                return Err(unsupported());
            }
            match derived(key, before) {
                Some((found, per_name)) => {
                    needs = Some(found);
                    keyed = per_name;
                }
                // Only the first condition of a rule can read another rule's variable.
                None if before.is_empty() => {
                    let found = ctx.producers.iter().find(|(name, _)| selects(key, name));
                    producer = Some(found.ok_or_else(unsupported)?.1.clone());
                }
                None => return Err(unsupported()),
            }
            include.push(chained(Variable::Derived));
            continue;
        }
        if !before.is_empty() && matches!(target, "MATCHED_VARS" | "MATCHED_VAR") {
            include.push(chained(if target == "MATCHED_VAR" {
                Variable::MatchedVar
            } else {
                Variable::MatchedVars
            }));
            continue;
        }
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
    let operand = operator(&statement.operator, ctx)?;
    let mut flow = Flow {
        operand_prefix: operand.prefix.clone(),
        operand_arg: operand.arg.clone(),
        ..Flow::default()
    };
    let mut needs_operand = None;
    if let Some(group) = operand.group {
        // The operand has to come from the capture that the target reads.
        let same = matches!(needs.as_deref(), Some([Piece::Group(_)]))
            && before
                .last()
                .is_some_and(|previous| previous.has("capture"));
        if !same {
            return Err("macro in operand".into());
        }
        flow.operand_derived = true;
        needs_operand = Some(vec![Piece::Group(group)]);
    }
    // A fact that lets the evaluator skip the expression on ordinary values.
    let required = match &operand.operator {
        Operator::Rx(pattern) if !operand.negated => {
            arkgate_engine::crs::analysis::required_bytes(pattern)
        }
        _ => vec![],
    };
    Ok(Built {
        link: Link {
            include,
            exclude,
            transforms,
            operator: operand.operator,
            negated: operand.negated,
            multi_match: statement.has("multiMatch"),
            removals: vec![],
            derive: vec![],
            operand_header: operand.header,
            required,
            flow,
        },
        needs,
        keyed,
        needs_operand,
        producer,
        content_types: operand.content_types,
    })
}

/// Builds every condition of a chain and wires the values handed between
/// them. Also returns whether any operand read the allowed media types.
fn chain_links(chain: &[Statement], phase: u8, ctx: &Context) -> Result<(Vec<Link>, bool), String> {
    let mut links: Vec<Link> = Vec::with_capacity(chain.len());
    let mut content_types = false;
    for (index, statement) in chain.iter().enumerate() {
        let built = link(statement, phase, ctx, &chain[..index])?;
        if let (Some(pieces), Some(earlier)) = (built.needs, links.last_mut()) {
            earlier.derive = pieces;
            if built.keyed {
                earlier.flow.gather = Gather::Keyed;
            }
        }
        if let (Some(pieces), Some(earlier)) = (built.needs_operand, links.last_mut()) {
            earlier.flow.derive_operand = pieces;
        }
        links.extend(built.producer);
        content_types |= built.content_types;
        links.push(built.link);
    }
    Ok((links, content_types))
}

/// The conditions of a rule that does not score.
fn conditions(chain: &[Statement], phase: u8, ctx: &Context) -> Result<Vec<Link>, String> {
    chain_links(chain, phase, ctx).map(|(links, _)| links)
}

fn translate(
    id: NonZeroU32,
    phase: Option<u8>,
    chain: &[Statement],
    ctx: &Context,
    highest: u8,
) -> Result<Rule, String> {
    let head = &chain[0];
    let phase = phase
        .filter(|p| (1..=4).contains(p))
        .ok_or("unsupported phase")?;
    if !(1..=MAX_LEVEL).contains(&highest) {
        return Err(format!("unsupported import paranoia level {highest}"));
    }
    // The level is the one `paranoia-level/N` tag of the rule.
    let mut tagged = head
        .actions
        .iter()
        .filter(|(name, _)| name == "tag")
        .filter_map(|(_, value)| value.strip_prefix("paranoia-level/"));
    let level = match (tagged.next().map(str::parse::<u8>), tagged.next()) {
        (Some(Ok(level)), None) if (1..=MAX_LEVEL).contains(&level) => Some(level),
        _ => None,
    };
    let level = match level {
        Some(level) if level <= highest => level,
        // The wording of a report at level 1 is kept as it was.
        _ if highest == 1 => return Err("outside explicit PL1".into()),
        Some(_) => return Err(format!("above paranoia level {highest}")),
        None => return Err("no single paranoia level".into()),
    };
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
    // The score variable has to be the one of the rule's own level.
    let update =
        format!("tx.{direction}_anomaly_score_pl{level}=+%{{tx.{severity}_anomaly_score}}");
    let mut scored = false;
    let mut forces_request_body = false;
    for (index, statement) in chain.iter().enumerate() {
        let last = index + 1 == chain.len();
        // The one variable a directive may fill for the next directive to read.
        let handed = exposed(statement).filter(|_| !last);
        for (name, value) in &statement.actions {
            match name.as_str() {
                "id" | "phase" | "block" | "severity" | "ver" | "rev" | "log" if index == 0 => {}
                "msg" | "logdata" | "tag" | "capture" | "multiMatch" | "chain" | "t" => {}
                // The caller turns a skip on match into conditions of later rules.
                "skipAfter" if last => {}
                "ctl" if last && value == "forceRequestBodyVariable=On" => {
                    forces_request_body = true;
                }
                "setvar" if *value == update => {
                    if scored || !last {
                        return Err("score update before the end of the rule".into());
                    }
                    scored = true;
                }
                "setvar" => {
                    let lower = value.to_ascii_lowercase();
                    let reporting = REPORTING_SCORES.iter().any(|category| {
                        value
                            .strip_prefix("tx.")
                            .and_then(|v| v.strip_prefix(category))
                            .and_then(|v| v.strip_prefix("_score=+%{tx."))
                            .and_then(|v| v.strip_suffix("_anomaly_score}"))
                            .is_some_and(|v| v == severity)
                    });
                    // Stock rules read this name only to write a log line.
                    let logged = lower.ends_with("_matched_var_name=%{matched_var_name}")
                        || lower == "tx.original_target=%{matched_var_name}";
                    let carried = handed.as_ref().is_some_and(|(name, _)| {
                        lower
                            .strip_prefix("tx.")
                            .and_then(|v| v.split_once('='))
                            .map(|v| v.0)
                            == Some(name.as_str())
                    });
                    if !reporting && !logged && !carried && !numbering(statement, value) {
                        return Err("unsupported variable update".into());
                    }
                }
                other => return Err(format!("unsupported action {other}")),
            }
        }
    }
    let (links, content_types) = chain_links(chain, phase, ctx)?;
    if content_types && ctx.exemptions.len() < 2 {
        return Err("depends on untranslated control rule 901360 or 901370".into());
    }
    if !scored {
        return Err("unsupported score update".into());
    }
    let rule = Rule {
        id,
        phase,
        links,
        // A media type that a built in rule allows for this request is not a finding.
        unless: if content_types {
            ctx.exemptions.to_vec()
        } else {
            vec![]
        },
        forces_request_body,
        points: NonZeroU32::new(points).unwrap(),
        level,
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

    const SCORE: &str = "setvar:'tx.inbound_anomaly_score_pl1=+%{tx.critical_anomaly_score}'";
    const TAIL: &str = "msg:'x',tag:'paranoia-level/1',severity:'CRITICAL'";

    /// Rule 942550 of CRS 4.25.2 with its own expression.
    fn rule_942550() -> String {
        let head = r##"SecRule REQUEST_FILENAME|REQUEST_COOKIES|REQUEST_COOKIES_NAMES|ARGS_NAMES|ARGS "@rx (?i)[\"'`][\[\{][^#\]\}]*[\]\}]+[\"'`]|(?:[\-@]>?|<@|@[\?@]|\?(?:(?:)|&|\|#>)|#(?:>>|-)|->>|[<>])[\"'`](?:[\[\{][^#\]\}]*[\]\}]+[\"'`]|\$[\.\[])|\bjson_extract\b[^\(]*\([^\)]*\)""##;
        format!(
            "{head} \"id:942550,phase:2,block,capture,t:none,t:urlDecodeUni,t:removeWhitespace,{TAIL},{SCORE}\""
        )
    }

    /// Rule 930120 of CRS 4.25.2. The test supplies two lines of its phrase file.
    fn rule_930120() -> String {
        format!(
            "SecRule REQUEST_COOKIES|REQUEST_COOKIES_NAMES|ARGS_NAMES|ARGS \"@pmFromFile lfi-os-files.data\" \
             \"id:930120,phase:2,block,capture,t:none,t:utf8toUnicode,t:urlDecodeUni,t:normalizePathWin,{TAIL},{SCORE}\""
        )
    }

    fn import(lines: &[String]) -> Report {
        let files = [("rules.conf".to_string(), lines.join("\n"))];
        let data = |_: &str, name: &str| {
            (name == "lfi-os-files.data").then(|| ".profile\netc/profile\n".to_string())
        };
        compile(&files, &data, Options::default())
    }

    fn matched(report: &Report, headers: &[(&str, &str)], body: Option<&str>) -> Vec<u32> {
        let headers: Vec<_> = headers
            .iter()
            .map(|(name, value)| (name.to_string(), value.as_bytes().to_vec()))
            .collect();
        let method = if body.is_some() { "POST" } else { "GET" };
        let tx = arkgate_engine::crs::Transaction::request(
            method,
            b"/",
            "HTTP/1.1",
            &headers,
            body.map(str::as_bytes),
            arkgate_engine::xml::Limits::default(),
        );
        let score = report.program.clone().prepare().unwrap().evaluate(&tx);
        score.matched.iter().map(|id| id.get()).collect()
    }

    /// The outcome of every directive that is not a rule.
    fn outcomes(report: &Report) -> Vec<String> {
        report
            .entries
            .iter()
            .filter(|entry| entry.id.is_none())
            .map(|entry| match &entry.outcome {
                Outcome::Control { effect } => format!("control: {effect}"),
                Outcome::Skipped { reason } => format!("skipped: {reason}"),
                Outcome::Translated => "translated".to_string(),
            })
            .collect()
    }

    const NONE: [u32; 0] = [];

    /// A rule at a level, behind the gate that stock CRS puts in front of it.
    fn leveled(id: u32, level: u8, score: u8) -> [String; 2] {
        [
            format!(
                "SecRule TX:DETECTION_PARANOIA_LEVEL \"@lt {level}\" \
                 \"id:{},phase:2,pass,nolog,skipAfter:END-{level}\"",
                id + 1000
            ),
            format!(
                "SecRule ARGS \"@contains bad{id}\" \"id:{id},phase:2,block,t:none,msg:'x',\
                 tag:'paranoia-level/{level}',severity:'CRITICAL',\
                 setvar:'tx.inbound_anomaly_score_pl{score}=+%{{tx.critical_anomaly_score}}'\""
            ),
        ]
    }

    fn import_at(level: u8, lines: &[String]) -> Report {
        let files = [("rules.conf".to_string(), lines.join("\n"))];
        let options = Options {
            paranoia_level: level,
            ..Options::default()
        };
        compile(&files, &|_, _| None, options)
    }

    fn reason(report: &Report, id: u32) -> String {
        let entry = report
            .entries
            .iter()
            .find(|e| e.id.map(NonZeroU32::get) == Some(id));
        match &entry.unwrap().outcome {
            Outcome::Skipped { reason } => reason.clone(),
            other => format!("{other:?}"),
        }
    }

    #[test]
    fn a_rule_keeps_its_level_up_to_the_highest_that_is_imported() {
        let lines: Vec<String> = (1..=4)
            .flat_map(|level| leveled(level.into(), level, level))
            .collect();
        for highest in 1..=4u8 {
            let report = import_at(highest, &lines);
            let levels: Vec<(u32, u8)> = report
                .program
                .rules
                .iter()
                .map(|r| (r.id.get(), r.level))
                .collect();
            let expected: Vec<(u32, u8)> = (1..=highest).map(|l| (l.into(), l)).collect();
            assert_eq!(levels, expected, "highest {highest}");
            assert_eq!(report.paranoia_level, highest);
            report.program.clone().prepare().unwrap();
        }
        // The default is level 1, with the reason a report had before levels.
        let stock = import(&lines);
        let json = |report: &Report| serde_json::to_string(report).unwrap();
        assert_eq!(json(&stock), json(&import_at(1, &lines)));
        assert_eq!(reason(&stock, 2), "outside explicit PL1");
        assert_eq!(reason(&import_at(2, &lines), 3), "above paranoia level 2");
        // Level 1 is not written, so a report at level 1 is what it was.
        let text = serde_json::to_string(&stock).unwrap();
        assert!(!text.contains("level"), "{text}");
        let text = serde_json::to_string(&import_at(2, &lines)).unwrap();
        assert!(text.contains(r#""paranoia_level":2"#) && text.contains(r#""level":2"#));
        assert!(!text.contains(r#""level":1"#));
    }

    #[test]
    fn a_level_that_cannot_be_read_skips_the_rule() {
        // The score variable of another level.
        let [_, wrong] = leveled(7, 2, 1);
        assert_eq!(
            reason(&import_at(4, &[wrong]), 7),
            "unsupported variable update"
        );
        let [_, plain] = leveled(8, 2, 2);
        for (tag, expected) in [
            ("tag:'paranoia-level/0'", "no single paranoia level"),
            ("tag:'paranoia-level/5'", "no single paranoia level"),
            ("tag:'paranoia-level/x'", "no single paranoia level"),
            ("tag:'other'", "no single paranoia level"),
            (
                "tag:'paranoia-level/2',tag:'paranoia-level/1'",
                "no single paranoia level",
            ),
        ] {
            let rule = plain.replace("tag:'paranoia-level/2'", tag);
            assert_eq!(
                reason(&import_at(4, std::slice::from_ref(&rule)), 8),
                expected,
                "{tag}"
            );
            assert_eq!(
                reason(&import_at(1, &[rule]), 8),
                "outside explicit PL1",
                "{tag}"
            );
        }
        // An import level outside 1 to 4 translates nothing.
        let lines: Vec<String> = leveled(1, 1, 1).into();
        for level in [0, 5, u8::MAX] {
            let report = import_at(level, &lines);
            assert!(report.program.rules.is_empty());
            assert_eq!(
                reason(&report, 1),
                format!("unsupported import paranoia level {level}")
            );
        }
    }

    /// The cookie of test 2 in the fixture file 999999 of CRS 4.25.2.
    const FCCDCF: &str = "%5Bnull%2Cnull%2Cnull%2Cnull%2Cnull%2Cnull%2C%5B%5B32%2C%22%5B%5C%2217891cd2-fd1c-416b-a0c7-be2127c321b1%5C%22%2C%5B1764611074%2C138000000%5D%5D%22%5D%5D%5D";

    #[test]
    fn a_target_update_excludes_the_consent_cookie_from_942550() {
        let cookie = format!("FCCDCF={FCCDCF}");
        let other = format!("session={FCCDCF}");
        let stock = import(&[rule_942550()]);
        assert_eq!(matched(&stock, &[("Cookie", &cookie)], None), [942550]);

        let update = r#"SecRuleUpdateTargetById 942550 "!REQUEST_COOKIES:FCCDCF""#;
        let report = import(&[rule_942550(), update.to_string()]);
        assert_eq!(
            outcomes(&report),
            ["control: removes !REQUEST_COOKIES:FCCDCF from rule 942550"]
        );
        assert_eq!(matched(&report, &[("Cookie", &cookie)], None), NONE);
        // The same value under any other name is still inspected.
        assert_eq!(matched(&report, &[("Cookie", &other)], None), [942550]);
        // Only the exclusion list of the first condition changed.
        let (before, after) = (&stock.program.rules[0], &report.program.rules[0]);
        assert_eq!(after.links[0].exclude.len(), 1);
        let mut same = after.clone();
        same.links[0].exclude.clear();
        assert_eq!(&same, before);
    }

    #[test]
    fn a_target_update_excludes_one_json_name_from_930120() {
        // Test 11 in the fixture file 999999.
        let json = [("Content-Type", "application/json")];
        let body = Some(r#"{"profile":"test"}"#);
        let stock = import(&[rule_930120()]);
        assert_eq!(matched(&stock, &json, body), [930120]);

        let update = "SecRuleUpdateTargetById 930120 !ARGS_NAMES:json.profile";
        let report = import(&[rule_930120(), update.to_string()]);
        assert_eq!(
            outcomes(&report),
            ["control: removes !ARGS_NAMES:json.profile from rule 930120"]
        );
        assert_eq!(matched(&report, &json, body), NONE);
        // Another name with the same phrase, and a value with it, still match.
        let nested = Some(r#"{"a":{"profile":"x"}}"#);
        assert_eq!(matched(&report, &json, nested), [930120]);
        let value = Some(r#"{"profile":"/etc/profile"}"#);
        assert_eq!(matched(&report, &json, value), [930120]);
    }

    #[test]
    fn an_expression_key_excludes_every_name_it_matches() {
        let update = r#"SecRuleUpdateTargetById 942550 "!REQUEST_COOKIES:/^_ga(?:_\w+)?$/""#;
        let report = import(&[rule_942550(), update.to_string(), update.to_string()]);
        // A repeated directive does not add the exclusion twice.
        assert_eq!(report.program.rules[0].links[0].exclude.len(), 1);
        let cases = [
            ("_ga", vec![]),
            ("_ga_5WLQM4K1ZX", vec![]),
            ("_gab", vec![942550]),
        ];
        for (name, wanted) in cases {
            let cookie = format!("{name}={FCCDCF}");
            assert_eq!(
                matched(&report, &[("Cookie", &cookie)], None),
                wanted,
                "{name}"
            );
        }
    }

    #[test]
    fn a_target_update_that_cannot_be_applied_leaves_the_rule_alone() {
        let stock = import(&[rule_942550()]);
        let unsupported = "unsupported target update";
        let cases = [
            (
                r#"942551 "!REQUEST_COOKIES:a""#,
                "rule 942551 is not translated",
            ),
            // Adding a target, replacing one and a range of rules are not read.
            (r#"942550 "REQUEST_COOKIES:a""#, unsupported),
            (r#"942550 "!ARGS:a" "ARGS:b""#, unsupported),
            (r#"942550-942560 "!ARGS:a""#, unsupported),
            (r#"942550 "!&ARGS:a""#, unsupported),
            ("942550", unsupported),
            (
                r#"942550 "!REQUEST_COOKIES:/(/""#,
                "unsupported or oversized expression",
            ),
            (
                r#"942550 "!RESPONSE_BODY""#,
                "variable RESPONSE_BODY outside phase 2",
            ),
            (r#"942550 "!TX:a""#, "unsupported variable TX"),
        ];
        for (update, reason) in cases {
            let update = format!("SecRuleUpdateTargetById {update}");
            let report = import(&[rule_942550(), update.clone()]);
            assert_eq!(
                outcomes(&report),
                [format!("skipped: {reason}")],
                "{update}"
            );
            assert_eq!(report.program.rules, stock.program.rules, "{update}");
        }
    }

    #[test]
    fn a_target_update_reaches_the_condition_of_the_rule_not_a_borrowed_one() {
        // Rule 2 reads a variable that rule 1 fills, so the condition of
        // rule 1 stands in front of its own.
        let lines = [
            "SecRule REQUEST_HEADERS:X-A \"@rx ^(.+)$\" \
             \"id:1,phase:2,pass,capture,t:none,nolog,setvar:'tx.seen=%{tx.1}'\""
                .to_string(),
            format!("SecRule TX:seen \"@rx evil\" \"id:2,phase:2,block,t:none,{TAIL},{SCORE}\""),
            "SecRuleUpdateTargetById 2 \"!REQUEST_HEADERS:X-B\"".to_string(),
        ];
        let report = import(&lines);
        let rule = &report.program.rules[0];
        assert_eq!(rule.links.len(), 2);
        assert!(rule.links[0].exclude.is_empty());
        assert_eq!(rule.links[1].exclude.len(), 1);
        assert_eq!(matched(&report, &[("X-A", "evil")], None), [2]);
    }

    #[test]
    fn byte_ranges_are_validated() {
        assert_eq!(byte_ranges("1-255").unwrap(), [(1, 255)]);
        assert_eq!(byte_ranges("9, 32-126").unwrap(), [(9, 9), (32, 126)]);
        assert!(byte_ranges("300").is_err());
        assert!(byte_ranges("9-1").is_err());
    }
}
