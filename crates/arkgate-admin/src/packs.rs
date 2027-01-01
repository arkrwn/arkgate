//! The rule packs of this build as the Rules page shows them.
//! The list is the same for every caller and holds nothing of the site.

use arkgate_config::kdl;
use arkgate_config::model::{ActionKind, Mode, Rule};
use arkgate_policy::packs::catalog;
use serde_json::{Value, json};

/// Every pack with its rules. `text` of a rule is the rule as a policy
/// writes it, acting and under a name of its own, for the person who wants
/// a rule that its pack wrote to record to act: the page puts that text
/// into the draft and switches the rule of the pack off.
pub(crate) fn list() -> Value {
    let packs: Vec<Value> = catalog()
        .iter()
        .map(|entry| {
            let pack = &entry.pack;
            let rules: Vec<Value> = pack
                .rules
                .iter()
                .map(|rule| {
                    let own = Rule {
                        id: format!("{}-{}", pack.pack, rule.id),
                        mode: Mode::Enforce,
                        when: rule.when.clone(),
                        action: rule.action.clone(),
                    };
                    json!({
                        "id": rule.id,
                        "name": format!("{}.{}", pack.pack, rule.id),
                        "mode": if rule.mode == Mode::Shadow { "shadow" } else { "enforce" },
                        "about": rule.about,
                        "tags": rule.tags,
                        "kind": match rule.action.kind {
                            ActionKind::Block => "block",
                            ActionKind::Respond => "respond",
                            ActionKind::Divert => "divert",
                        },
                        "status": rule.action.status,
                        "reason": rule.action.reason,
                        "text": kdl::rule_to_string(&own),
                    })
                })
                .collect();
            json!({
                "folder": entry.folder,
                "name": pack.pack,
                "version": pack.version,
                "title": pack.title,
                "description": pack.description,
                "author": pack.author,
                "license": pack.license,
                "rules": rules,
            })
        })
        .collect();
    json!({ "packs": packs })
}

pub(crate) fn example() -> Value {
    json!({"packs":[{"folder":"default","name":"probes","version":"1.0.0",
        "title":"Requests for files that no application serves on purpose",
        "description":"Paths that a scanner asks for to find secrets.","author":"Arkgate","license":"LicenseRef-Arkgate-1.0",
        "rules":[{"id":"dot-env","name":"probes.dot-env","mode":"enforce",
            "about":"An environment file such as .env, at any depth.","tags":["recon","secrets"],
            "kind":"block","status":404,"reason":"PROBE_DOT_ENV",
            "text":"rule \"probes-dot-env\" {\n    when {\n        path regex=\"(^|/)\\\\.env$\"\n    }\n    action \"block\" status=404 reason=\"PROBE_DOT_ENV\"\n}\n"}]}]})
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkgate_config::{Format, formats};

    #[test]
    fn the_text_of_every_rule_is_a_rule_that_a_policy_takes() {
        let list = list();
        let packs = list["packs"].as_array().unwrap();
        assert!(!packs.is_empty());
        let mut names = std::collections::HashSet::new();
        for pack in packs {
            for rule in pack["rules"].as_array().unwrap() {
                let text = format!("schema-version 1\n{}", rule["text"].as_str().unwrap());
                let policy = formats::parse(Format::Kdl, &text)
                    .unwrap_or_else(|error| panic!("{error:?}\n{text}"));
                assert_eq!(policy.rules.len(), 1);
                assert_eq!(policy.rules[0].mode, Mode::Enforce);
                assert!(!policy.rules[0].id.contains('.'), "{}", policy.rules[0].id);
                assert!(names.insert(policy.rules[0].id.clone()));
                arkgate_policy::compile::compile(&policy, std::path::Path::new("."))
                    .unwrap_or_else(|error| panic!("{error:?}\n{text}"));
            }
        }
    }

    #[test]
    fn the_example_has_the_fields_of_the_list() {
        let keys = |value: &Value| {
            value
                .as_object()
                .unwrap()
                .keys()
                .cloned()
                .collect::<Vec<_>>()
        };
        let (list, example) = (list(), example());
        assert_eq!(keys(&list["packs"][0]), keys(&example["packs"][0]));
        assert_eq!(
            keys(&list["packs"][0]["rules"][0]),
            keys(&example["packs"][0]["rules"][0])
        );
    }
}
