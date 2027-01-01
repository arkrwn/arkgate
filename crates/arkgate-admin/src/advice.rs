//! Warnings for a policy that names something no proxy declares: an address
//! list, or a honeypot upstream for a divert, a scoring stage or the decoy
//! of a flow. Each proxy refuses such a policy when it loads it, so a
//! warning before the approval saves a failed reload. The proxies publish
//! the names of their process file on the metrics page, names only. A proxy
//! that does not publish them, or that is down, gives no warning. Nothing
//! here refuses a proposal.

use super::Api;
use crate::fleet::Declared;
use crate::policies::Checked;
use arkgate_engine::{CompiledPolicy, decision::Action, scoring::ScoringAction};
use std::collections::BTreeSet;

/// The most warnings of one answer, and the most replicas named in one.
const MAX_WARNINGS: usize = 32;
const MAX_NAMED: usize = 3;

/// What a policy names and a process file has to declare.
#[derive(Debug, Default, PartialEq)]
pub struct Needs {
    pub lists: BTreeSet<String>,
    /// Name and where it is used.
    pub honeypots: BTreeSet<(String, String)>,
}

impl Needs {
    pub fn of(policy: &CompiledPolicy) -> Self {
        let mut needs = Self {
            lists: arkgate_engine::lists::referenced(policy)
                .into_iter()
                .collect(),
            ..Self::default()
        };
        let routed = policy.routes.iter().flat_map(|route| &route.rules);
        for rule in policy.rules.iter().chain(routed) {
            if let Action::Divert { upstream, .. } = &rule.action {
                needs
                    .honeypots
                    .insert((upstream.clone(), format!("divert of rule {}", rule.id)));
            }
        }
        let stages = policy.scoring.iter().flat_map(|scoring| &scoring.stages);
        for stage in stages {
            if let ScoringAction::Divert { upstream, .. } = &stage.action {
                let place = format!("divert of a scoring stage at {}", stage.enter);
                needs.honeypots.insert((upstream.clone(), place));
            }
        }
        for flow in &policy.flows {
            if let Some(decoy) = &flow.decoy {
                needs
                    .honeypots
                    .insert((decoy.clone(), format!("decoy of flow {}", flow.id)));
            }
        }
        needs
    }
}

/// The warnings, in a fixed order. `published` are the honeypots that the
/// admin server itself publishes to every proxy with the policy.
pub fn warnings(
    needs: &Needs,
    published: &BTreeSet<String>,
    declared: &[(String, Declared)],
) -> Vec<String> {
    let mut found = Vec::new();
    for list in &needs.lists {
        let lacking: Vec<&str> = declared
            .iter()
            .filter(|(_, d)| !d.lists.contains(list))
            .map(|(name, _)| name.as_str())
            .collect();
        if !lacking.is_empty() {
            let text = format!(
                "The address list `{list}` is not declared by {}.",
                named(&lacking)
            );
            found.push(format!(
                "{text} A proxy refuses a policy that tests a list it does not have."
            ));
        }
    }
    for (name, place) in &needs.honeypots {
        if published.contains(name) {
            continue;
        }
        // The proxies publish a tag of the name, not the name.
        let tag = arkgate_engine::lists::honeypot_tag(name);
        let lacking: Vec<&str> = declared
            .iter()
            .filter(|(_, d)| !d.honeypots.contains(&tag))
            .map(|(proxy, _)| proxy.as_str())
            .collect();
        if !lacking.is_empty() {
            let text = format!(
                "The {place} names `{name}`, which is not a honeypot upstream of {}.",
                named(&lacking)
            );
            found.push(format!(
                "{text} A proxy refuses a policy that diverts to something else."
            ));
        }
    }
    found.truncate(MAX_WARNINGS);
    found
}

fn named(proxies: &[&str]) -> String {
    let shown: Vec<String> = proxies
        .iter()
        .take(MAX_NAMED)
        .map(|name| format!("`{}`", name.escape_debug()))
        .collect();
    match proxies.len().saturating_sub(MAX_NAMED) {
        0 => shown.join(", "),
        more => format!("{} and {more} more", shown.join(", ")),
    }
}

impl Api {
    /// The warnings for a checked policy that comes with these upstreams of
    /// its own, or with none. They are read when somebody asks, against the
    /// proxies that answer now.
    pub(super) fn advice(
        &self,
        checked: &Checked,
        own: Option<&arkgate_state::Settings>,
    ) -> Vec<String> {
        let needs = Needs::of(checked.compiled());
        if needs == Needs::default() {
            return Vec::new();
        }
        let active = self.policies.active().ok().and_then(|v| v.settings);
        // A proposal with upstreams of its own replaces the set of the
        // active version, as the publishing does.
        let settings = own.or(active.as_ref());
        let published = settings
            .into_iter()
            .flat_map(|settings| &settings.upstreams)
            .filter(|upstream| upstream.honeypot)
            .map(|upstream| upstream.name.clone())
            .collect();
        warnings(&needs, &published, &self.fleet.declared())
    }

    /// The same for a text that is stored, as of now. A text that does not
    /// check has no warnings: the check says why.
    pub(super) fn advice_for(
        &self,
        text: &str,
        own: Option<&arkgate_state::Settings>,
    ) -> Vec<String> {
        match self.policies.check(text) {
            Ok(checked) => self.advice(&checked, own),
            Err(_) => Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn declared(tags: &[&str]) -> Vec<(String, Declared)> {
        let found = Declared {
            honeypots: tags.iter().map(|tag| (*tag).to_owned()).collect(),
            ..Declared::default()
        };
        vec![("proxy-1".to_owned(), found)]
    }

    fn needs(name: &str) -> Needs {
        let mut needs = Needs::default();
        needs
            .honeypots
            .insert((name.to_owned(), "divert of rule R".to_owned()));
        needs
    }

    #[test]
    fn a_honeypot_is_compared_by_its_tag() {
        let tag = arkgate_engine::lists::honeypot_tag("trap");
        let none = BTreeSet::new();
        assert!(warnings(&needs("trap"), &none, &declared(&[&tag])).is_empty());
        let found = warnings(&needs("trap"), &none, &declared(&[]));
        assert_eq!(found.len(), 1, "{found:?}");
        // The name itself on a page is not a declaration any more.
        assert_eq!(
            warnings(&needs("trap"), &none, &declared(&["trap"])).len(),
            1
        );
        let other = arkgate_engine::lists::honeypot_tag("other");
        assert_eq!(
            warnings(&needs("trap"), &none, &declared(&[&other])).len(),
            1
        );
    }
}
