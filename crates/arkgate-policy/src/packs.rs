//! The rule packs that this build carries: the files of the
//! folder `rules` of the repository, read once.

use std::collections::HashSet;
use std::path::Path;
use std::sync::OnceLock;

use arkgate_config::model as m;
use arkgate_config::pack::Pack;
use arkgate_config::{Format, formats};

use crate::error::{Diagnostic, PolicyError};

/// The folders of `rules`. A name of a folder is no name of a pack.
pub const FOLDERS: [&str; 2] = ["default", "community"];

/// The licenses that a file of the folder may name: the license of the build
/// that carries it, and Apache-2.0 for a pack that its author shares under
/// that.
pub const LICENSES: [&str; 2] = ["LicenseRef-Arkgate-1.0", "Apache-2.0"];

pub const MAX_RULES: usize = 64;
pub const MAX_TESTS: usize = 256;
const MAX_TAGS: usize = 6;

/// The folder, the name, the extension and the text of every file.
static FILES: &[(&str, &str, &str, &str)] = include!(concat!(env!("OUT_DIR"), "/packs.rs"));

/// A pack of this build.
#[derive(Debug)]
pub struct Entry {
    /// `default` or `community`.
    pub folder: &'static str,
    pub pack: Pack,
}

/// Every pack of this build, the folder `default` first, each folder in
/// the order of the names. The build script has read each file once
/// already, so a file that does not read here is a mistake of the build.
pub fn catalog() -> &'static [Entry] {
    static CATALOG: OnceLock<Vec<Entry>> = OnceLock::new();
    CATALOG.get_or_init(|| {
        let read = |&(folder, _, extension, text): &(&'static str, &str, &str, &str)| {
            let format = Format::from_extension(extension).ok()?;
            let pack = formats::parse_pack(format, text).ok()?;
            Some(Entry { folder, pack })
        };
        FILES.iter().filter_map(read).collect()
    })
}

/// The pack with this name.
pub fn named(name: &str) -> Option<&'static Entry> {
    catalog().iter().find(|entry| entry.pack.pack == name)
}

/// Lower case letters, digits and `-`, starting with a letter.
fn is_name(text: &str, longest: usize) -> bool {
    let mut bytes = text.bytes();
    let first = bytes.next().is_some_and(|byte| byte.is_ascii_lowercase());
    let rest = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-';
    first && text.len() >= 2 && text.len() <= longest && bytes.all(rest)
}

/// One line of 1 to `longest` characters without a control character.
fn is_line(text: &str, longest: usize) -> bool {
    let count = text.chars().count();
    (1..=longest).contains(&count) && text.trim() == text && !text.chars().any(char::is_control)
}

fn is_version(text: &str) -> bool {
    let number = |part: &str| {
        !part.is_empty()
            && part.len() <= 6
            && part.bytes().all(|byte| byte.is_ascii_digit())
            && (part == "0" || !part.starts_with('0'))
    };
    let parts: Vec<&str> = text.split('.').collect();
    parts.len() == 3 && parts.into_iter().all(number)
}

/// What a pack may not ask of the policy that uses it. A pack knows
/// neither the address lists nor the upstreams of that policy.
fn outside(condition: &m::Condition) -> Option<&'static str> {
    match condition {
        m::Condition::All(list) | m::Condition::Any(list) => list.iter().find_map(outside),
        m::Condition::Not(one) => outside(one),
        m::Condition::AddressList(_) => Some("an address list"),
        _ => None,
    }
}

/// Everything that is wrong with a pack: its words, its rules, and its
/// tests, which run against the rules with every rule acting. Nothing is
/// wrong with a pack that returns an empty list.
pub fn check(pack: &Pack) -> Vec<Diagnostic> {
    let mut found = Vec::new();
    let mut error =
        |location: String, message: String| found.push(Diagnostic { location, message });
    let name = &pack.pack;
    // `trap` is the start of the names of the rules of the `traps` block.
    if !is_name(name, 32) || FOLDERS.contains(&name.as_str()) || name == "trap" {
        let message = "the name of a pack is 2 to 32 characters of a-z, 0-9 and -, starts with a letter, and is no name of a folder and not `trap`";
        error("pack".into(), message.into());
    }
    if !is_version(&pack.version) {
        let message = format!("`{}` is no MAJOR.MINOR.PATCH", pack.version);
        error("pack.version".into(), message);
    }
    for (field, text, longest) in [("title", &pack.title, 80), ("author", &pack.author, 80)] {
        if !is_line(text, longest) {
            let message = format!("one line of 1 to {longest} characters");
            error(format!("pack.{field}"), message);
        }
    }
    let length = pack.description.chars().count();
    if !(1..=800).contains(&length)
        || pack
            .description
            .chars()
            .any(|c| c.is_control() && c != '\n')
    {
        error("pack.description".into(), "1 to 800 characters".into());
    }
    if !LICENSES.contains(&pack.license.as_str()) {
        let message = format!(
            "the folder takes {} or {} only: the license of the build that carries it, or the one that a shared pack has",
            LICENSES[0], LICENSES[1]
        );
        error("pack.license".into(), message);
    }
    if pack.rules.is_empty() || pack.rules.len() > MAX_RULES {
        let message = format!("1 to {MAX_RULES} rules, found {}", pack.rules.len());
        error("rules".into(), message);
    }
    if pack.tests.len() > MAX_TESTS {
        let message = format!("at most {MAX_TESTS} tests, found {}", pack.tests.len());
        error("tests".into(), message);
    }
    let (mut ids, mut reasons) = (HashSet::new(), HashSet::new());
    for rule in &pack.rules {
        let at = format!("rules[{}]", rule.id);
        if !is_name(&rule.id, 48) {
            let message = "the name of a rule is 2 to 48 characters of a-z, 0-9 and -, and starts with a letter";
            error(at.clone(), message.into());
        }
        if !ids.insert(rule.id.as_str()) {
            error(at.clone(), "the name is used more than once".into());
        }
        if !is_line(&rule.about, 300) {
            error(
                format!("{at}.about"),
                "one line of 1 to 300 characters".into(),
            );
        }
        if rule.tags.len() > MAX_TAGS || rule.tags.iter().any(|tag| !is_name(tag, 24)) {
            let message =
                format!("at most {MAX_TAGS} tags, each 2 to 24 characters of a-z, 0-9 and -");
            error(format!("{at}.tags"), message);
        }
        if rule.action.kind == m::ActionKind::Divert {
            let message =
                "a pack does not know the upstreams of a policy: use \"block\" or \"respond\"";
            error(format!("{at}.action"), message.into());
        }
        if !reasons.insert(rule.action.reason.as_str()) {
            let message =
                "the reason code is used by another rule of the pack: one code names one rule";
            error(format!("{at}.action.reason"), message.into());
        }
        if let Some(what) = outside(&rule.when) {
            let message =
                format!("a pack does not know the policy that uses it, and this asks for {what}");
            error(format!("{at}.when"), message);
        }
        // A rule without a request that it matches says nothing that can
        // be checked.
        let proven = pack.tests.iter().any(|test| {
            test.expect.action != m::ExpectAction::Allow
                && test.expect.reason.as_deref() == Some(rule.action.reason.as_str())
        });
        if !proven {
            let message = format!(
                "no test expects the reason {}: a rule needs a request that it matches",
                rule.action.reason
            );
            error(at.clone(), message);
        }
    }
    let spares = |test: &&m::TestCase| test.expect.action == m::ExpectAction::Allow;
    if pack.tests.iter().filter(spares).count() == 0 {
        let message = "no test expects \"allow\": a pack needs a request that it leaves alone";
        error("tests".into(), message.into());
    }
    let mut names = HashSet::new();
    for test in &pack.tests {
        if !names.insert(test.name.as_str()) {
            let message = "the name is used more than once".to_string();
            error(format!("tests[{}]", test.name), message);
        }
    }
    if !found.is_empty() {
        return found;
    }
    // The rules as a policy runs them, each acting, so that a test of a
    // rule that the pack writes to record still says what it matches.
    let rules = pack.rules.iter().map(|rule| m::Rule {
        mode: m::Mode::Enforce,
        ..rule.rule(name)
    });
    let policy = m::Policy {
        schema_version: arkgate_config::SCHEMA_VERSION,
        rules: rules.collect(),
        ..m::Policy::default()
    };
    let compiled = match crate::compile::compile(&policy, Path::new(".")) {
        Ok(compiled) => compiled,
        Err(PolicyError::Invalid(list)) => return list,
        Err(other) => {
            return vec![Diagnostic {
                location: String::new(),
                message: other.to_string(),
            }];
        }
    };
    // A fixed time: a pack has no exception that could expire.
    match crate::selftest::run(&compiled, &pack.tests, 0) {
        Ok(()) => Vec::new(),
        Err(PolicyError::TestsFailed(list) | PolicyError::Invalid(list)) => list,
        Err(other) => vec![Diagnostic {
            location: String::new(),
            message: other.to_string(),
        }],
    }
}
