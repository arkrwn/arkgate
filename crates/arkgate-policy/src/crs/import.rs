//! Conservative translation for stock CRS score weights.
use super::{Entry, Outcome, Program, Report};
use arkgate_engine::{
    crs::{Key, Link, Operator, Rule, Selector, Variable},
    ir::Pattern,
};
use std::{collections::HashSet, num::NonZeroU32};

pub fn compile(files: &[(String, String)]) -> Report {
    let mut report = Report {
        program: Program {
            inbound: NonZeroU32::new(5).unwrap(),
            outbound: NonZeroU32::new(4).unwrap(),
            rules: vec![],
        },
        entries: vec![],
    };
    let mut seen = HashSet::new();
    for (name, text) in files {
        let mut lines = text.lines().enumerate();
        let mut chained = false;
        while let Some((index, line)) = lines.next() {
            let mut statement = line.trim().to_owned();
            if statement.is_empty() || statement.starts_with('#') {
                continue;
            }
            while statement.ends_with('\\') {
                let Some((_, next)) = lines.next() else { break };
                statement.pop();
                statement.push_str(next.trim());
            }
            let mut entry = Entry {
                file: name.clone(),
                line: index + 1,
                id: None,
                phase: None,
                outcome: Outcome::Translated,
            };
            let result = translate(&statement, &mut entry);
            let previous = chained;
            chained = statement.split([',', '"']).any(|v| v.trim() == "chain");
            let reason = if entry.id.is_some_and(|id| !seen.insert(id)) {
                "duplicate rule ID"
            } else if previous || chained {
                "chained rule"
            } else {
                match result {
                    Ok(rule) => {
                        report.program.rules.push(rule);
                        report.entries.push(entry);
                        continue;
                    }
                    Err(message) => message,
                }
            };
            entry.outcome = Outcome::Skipped {
                reason: reason.into(),
            };
            report.entries.push(entry);
        }
    }
    report
}

fn translate(line: &str, entry: &mut Entry) -> Result<Rule, &'static str> {
    let Some(rest) = line.strip_prefix("SecRule ") else {
        return Err("non-rule directive");
    };
    let (field, rest) = rest.split_once('"').ok_or("missing operator")?;
    let (op, actions) = rest.split_once("\" \"").ok_or("expected quoted actions")?;
    let actions = actions.strip_suffix('"').ok_or("unterminated actions")?;
    let mut parts = Vec::new();
    let mut quoted = false;
    let mut start = 0;
    for (i, c) in actions.char_indices() {
        match c {
            '\'' => quoted = !quoted,
            ',' if !quoted => {
                parts.push(actions[start..i].trim());
                start = i + 1;
            }
            _ => {}
        }
    }
    parts.push(actions[start..].trim());
    let value = |prefix: &str| parts.iter().find_map(|a| a.strip_prefix(prefix));
    entry.id = value("id:").and_then(|s| s.parse().ok());
    entry.phase = value("phase:").and_then(|s| s.parse().ok());
    let id = entry.id.ok_or("missing or invalid rule ID")?;
    if quoted || actions.contains("\\'") {
        return Err("ambiguous quoting");
    }
    if value("tag:'paranoia-level/") != Some("1'") {
        return Err("outside explicit PL1");
    }
    if op.contains("@detectSQLi") || op.contains("@detectXSS") {
        return Err("tokenizer parity pending");
    }
    if !parts.contains(&"block") || !parts.contains(&"t:none") {
        return Err("requires block and t:none");
    }
    let mut names = HashSet::new();
    for part in &parts {
        let name = part.split(':').next().unwrap_or_default();
        match name {
            "tag" | "msg" | "logdata" | "ver" | "rev" => continue,
            "id" | "phase" | "severity" | "setvar" | "block" | "t" if names.insert(name) => {}
            _ => return Err("unsupported or repeated action"),
        }
    }
    let (severity, points) = match value("severity:") {
        Some("'CRITICAL'") => ("critical", 5),
        Some("'ERROR'") => ("error", 4),
        Some("'WARNING'") => ("warning", 3),
        Some("'NOTICE'") => ("notice", 2),
        _ => return Err("unsupported severity"),
    };
    let header = |name: &str| {
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
            return Err("unsupported header selector");
        }
        Ok(name.to_ascii_lowercase())
    };
    let plain = |variable| Selector {
        variable,
        key: None,
        count: false,
    };
    let named = |variable, name: &str| {
        header(name).map(|name| Selector {
            key: Some(Key::Name(name)),
            ..plain(variable)
        })
    };
    let (direction, target) = match (entry.phase, field.trim()) {
        (Some(1 | 2), "REQUEST_METHOD") => ("inbound", plain(Variable::RequestMethod)),
        (Some(2), "REQUEST_BODY") => ("inbound", plain(Variable::RequestBody)),
        (Some(4), "RESPONSE_BODY") => ("outbound", plain(Variable::ResponseBody)),
        (Some(1 | 2), f) if f.starts_with("REQUEST_HEADERS:") => {
            ("inbound", named(Variable::RequestHeaders, &f[16..])?)
        }
        (Some(3 | 4), f) if f.starts_with("RESPONSE_HEADERS:") => {
            ("outbound", named(Variable::ResponseHeaders, &f[17..])?)
        }
        _ => return Err("unsupported phase or target"),
    };
    let update = format!("'tx.{direction}_anomaly_score_pl1=+%{{tx.{severity}_anomaly_score}}'");
    if value("setvar:") != Some(update.as_str()) {
        return Err("unsupported score update");
    }
    let negated = op.starts_with('!');
    let (kind, arg) = op
        .strip_prefix('!')
        .unwrap_or(op)
        .split_once(' ')
        .ok_or("unsupported operator")?;
    if arg.contains("%{") || arg.contains('"') || !arg.is_ascii() {
        return Err("dynamic or escaped operand");
    }
    let operator = match kind {
        "@streq" => Operator::Streq(arg.into()),
        "@contains" => Operator::Contains(arg.into()),
        "@beginsWith" => Operator::BeginsWith(arg.into()),
        "@endsWith" => Operator::EndsWith(arg.into()),
        "@rx" => Operator::Rx(Pattern { source: arg.into() }),
        _ => return Err("unsupported operator"),
    };
    let rule = Rule {
        id,
        phase: entry.phase.unwrap_or_default(),
        links: vec![Link {
            include: vec![target],
            exclude: vec![],
            transforms: vec![],
            operator,
            negated,
            multi_match: false,
        }],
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
