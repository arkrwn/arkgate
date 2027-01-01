//! The `packs` block of a policy: the rules of the packs that
//! the policy names become rules of the policy.

use std::collections::HashSet;

use arkgate_config::model as m;
use arkgate_config::pack::Packs;
use arkgate_engine::ir;

use super::{BodyAccess, Compiler};
use crate::packs::{Entry, FOLDERS, catalog};

impl Compiler<'_> {
    pub(super) fn packs(&mut self, block: &Packs, rule_ids: &mut HashSet<String>) -> Vec<ir::Rule> {
        if block.is_empty() {
            return Vec::new();
        }
        if block.uses.is_empty() {
            self.error("packs", "the block names no pack: add a `use` line");
        }
        // Every pack that the block names, once, in the order of the block.
        let mut used: Vec<(&'static Entry, bool)> = Vec::new();
        for (index, line) in block.uses.iter().enumerate() {
            let at = format!("packs.use[{index}]");
            let shadow = match line.mode {
                Some(m::Mode::Shadow) => true,
                Some(m::Mode::Enforce) => {
                    let message = "only \"shadow\" can be set here: without `mode` each rule runs as its pack wrote it, and a rule that a pack wrote to record acts only as a rule of the policy itself";
                    self.error(&format!("{at}.mode"), message);
                    false
                }
                None => false,
            };
            let found: Vec<&'static Entry> = if FOLDERS.contains(&line.name.as_str()) {
                let folder = |entry: &&Entry| entry.folder == line.name;
                catalog().iter().filter(folder).collect()
            } else {
                let named = |entry: &&Entry| entry.pack.pack == line.name;
                catalog().iter().filter(named).collect()
            };
            if found.is_empty() {
                let message = format!(
                    "this build has no pack and no folder `{}`: `arkgate pack list` prints what it has",
                    line.name
                );
                self.error(&at, message);
            }
            for entry in found {
                if used.iter().any(|(other, _)| std::ptr::eq(*other, entry)) {
                    let message = format!("the pack `{}` is named more than once", entry.pack.pack);
                    self.error(&at, message);
                } else {
                    used.push((entry, shadow));
                }
            }
        }
        // A rule that is switched off has to exist in a pack that runs.
        // A name that matches nothing would leave on what its author
        // meant to switch off.
        let mut off = HashSet::new();
        for (index, name) in block.off.iter().enumerate() {
            let at = format!("packs.off[{index}]");
            let known = used.iter().any(|(entry, _)| {
                let pack = entry.pack.pack.as_str();
                let rule = name
                    .strip_prefix(pack)
                    .and_then(|rest| rest.strip_prefix('.'));
                rule.is_some_and(|rule| entry.pack.rules.iter().any(|one| one.id == rule))
            });
            if !known {
                let message = format!(
                    "`{name}` is no rule of a pack that this block uses: a rule is named `<pack>.<rule>`"
                );
                self.error(&at, message);
            }
            if !off.insert(name.as_str()) {
                self.error(&at, format!("`{name}` is switched off more than once"));
            }
        }
        let mut rules = Vec::new();
        for (entry, shadow) in used {
            let pack = entry.pack.pack.as_str();
            for rule in &entry.pack.rules {
                let mut rule = rule.rule(pack);
                if off.contains(rule.id.as_str()) {
                    continue;
                }
                if shadow {
                    rule.mode = m::Mode::Shadow;
                }
                let at = format!("packs[{}]", rule.id);
                self.unique(rule_ids, "rule", &rule.id, &at);
                rules.push(self.rule(&rule, &at, BodyAccess::NotInThisPosition));
            }
        }
        rules
    }
}
