//! The rule packs of the folder `rules`: every pack that the
//! build carries is sound, and a policy gets from the `packs` block what
//! the block says.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use arkgate_config::model::Policy;
use arkgate_config::{Format, formats};
use arkgate_engine::CompiledPolicy;
use arkgate_policy::compile::compile;
use arkgate_policy::hash::policy_hash;
use arkgate_policy::{PolicyError, packs};

fn repository() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("the repository root exists")
}

fn policy(text: &str) -> Policy {
    formats::parse(Format::Kdl, text).unwrap_or_else(|error| panic!("{error:?}\n{text}"))
}

fn compiled(text: &str) -> CompiledPolicy {
    compile(&policy(text), Path::new(".")).unwrap_or_else(|error| panic!("{error:?}\n{text}"))
}

/// The messages of a policy that does not compile.
fn refused(text: &str) -> String {
    match compile(&policy(text), Path::new(".")) {
        Err(PolicyError::Invalid(list)) => list
            .iter()
            .map(|one| format!("{}: {}", one.location, one.message))
            .collect::<Vec<_>>()
            .join("\n"),
        other => panic!("expected a refusal, got {other:?}\n{text}"),
    }
}

fn rule_ids(policy: &CompiledPolicy) -> Vec<String> {
    policy.rules.iter().map(|rule| rule.id.clone()).collect()
}

#[test]
fn every_file_of_the_folder_is_a_pack_of_the_build() {
    let root = repository().join("rules");
    let mut files = 0;
    for folder in packs::FOLDERS {
        for entry in std::fs::read_dir(root.join(folder)).unwrap() {
            let path = entry.unwrap().path();
            let extension = path.extension().and_then(|e| e.to_str()).unwrap_or("");
            if Format::from_extension(extension).is_err() {
                assert_eq!(extension, "md", "{} is no pack and no page", path.display());
                continue;
            }
            files += 1;
            let stem = path.file_stem().unwrap().to_str().unwrap();
            let found = packs::named(stem).unwrap_or_else(|| panic!("{stem} is not in the build"));
            assert_eq!(found.folder, folder, "{stem}");
        }
    }
    assert_eq!(files, packs::catalog().len());
    assert!(
        packs::catalog()
            .iter()
            .any(|entry| entry.folder == "default")
    );
    assert!(
        packs::catalog()
            .iter()
            .any(|entry| entry.folder == "community")
    );
}

#[test]
fn nothing_is_wrong_with_a_pack_of_the_build() {
    for entry in packs::catalog() {
        let found = packs::check(&entry.pack);
        assert!(found.is_empty(), "{}: {found:#?}", entry.pack.pack);
    }
}

#[test]
fn a_name_and_a_reason_code_are_used_once_across_the_folders() {
    let (mut names, mut reasons) = (HashSet::new(), HashSet::new());
    for entry in packs::catalog() {
        let pack = &entry.pack;
        assert!(
            names.insert(pack.pack.as_str()),
            "two packs are named {}",
            pack.pack
        );
        for rule in &pack.rules {
            let reason = rule.action.reason.as_str();
            assert!(
                reasons.insert(reason),
                "{}.{} shares {reason}",
                pack.pack,
                rule.id
            );
        }
    }
}

#[test]
fn the_pages_of_the_folder_name_every_pack() {
    let root = repository().join("rules");
    for folder in packs::FOLDERS {
        let page = std::fs::read_to_string(root.join(folder).join("README.md")).unwrap();
        for entry in packs::catalog()
            .iter()
            .filter(|entry| entry.folder == folder)
        {
            let name = &entry.pack.pack;
            assert!(
                page.contains(&format!("[`{name}`]")),
                "{folder}/README.md lacks {name}"
            );
        }
    }
}

#[test]
fn the_page_of_the_default_folder_counts_the_rules() {
    let page = std::fs::read_to_string(repository().join("rules/default/README.md")).unwrap();
    for entry in packs::catalog()
        .iter()
        .filter(|entry| entry.folder == "default")
    {
        let pack = &entry.pack;
        let recording = pack
            .rules
            .iter()
            .filter(|rule| rule.mode == arkgate_config::model::Mode::Shadow)
            .count();
        let row = page
            .lines()
            .find(|line| line.contains(&format!("[`{}`]", pack.pack)))
            .unwrap();
        let end = format!("| {} | {recording} |", pack.rules.len() - recording);
        assert!(row.ends_with(&end), "{row} does not end with {end}");
    }
}

#[test]
fn the_template_is_a_pack_that_passes_its_check() {
    let text = std::fs::read_to_string(repository().join("rules/template.kdl")).unwrap();
    let pack = formats::parse_pack(Format::Kdl, &text).unwrap();
    assert_eq!(pack.pack, "template");
    assert_eq!(packs::check(&pack), Vec::new());
    assert!(
        packs::named("template").is_none(),
        "the template is no pack of the build"
    );
}

#[test]
fn a_pack_reads_the_same_in_every_format() {
    for entry in packs::catalog() {
        for format in [Format::Kdl, Format::Json, Format::Toml] {
            let text = formats::serialize_pack(format, &entry.pack).unwrap();
            let back = formats::parse_pack(format, &text)
                .unwrap_or_else(|error| panic!("{} as {format:?}: {error:?}", entry.pack.pack));
            assert_eq!(back, entry.pack, "{} as {format:?}", entry.pack.pack);
        }
    }
}

#[test]
fn a_policy_without_the_block_has_no_rule_of_a_pack() {
    let plain = compiled("schema-version 1\n");
    assert!(plain.rules.is_empty());
    let text = formats::serialize(Format::Json, &policy("schema-version 1\n")).unwrap();
    assert!(!text.contains("packs"), "{text}");
}

#[test]
fn the_default_folder_gives_every_rule_of_its_packs_after_the_rules_of_the_policy() {
    let text = r#"schema-version 1
rule "own" {
    when { path exact="/own" }
    action "block" status=403 reason="OWN"
}
packs {
    use "default"
}
"#;
    let ids = rule_ids(&compiled(text));
    assert_eq!(ids[0], "own");
    let mut expected = vec!["own".to_string()];
    for entry in packs::catalog()
        .iter()
        .filter(|entry| entry.folder == "default")
    {
        for rule in &entry.pack.rules {
            expected.push(format!("{}.{}", entry.pack.pack, rule.id));
        }
    }
    assert_eq!(ids, expected);
    assert!(!ids.iter().any(|id| id.starts_with("wordpress.")));
}

#[test]
fn one_pack_by_name_and_the_order_of_the_block() {
    let text = "schema-version 1\npacks {\n    use \"wordpress\"\n    use \"protocol\"\n}\n";
    let ids = rule_ids(&compiled(text));
    let first_protocol = ids
        .iter()
        .position(|id| id.starts_with("protocol."))
        .unwrap();
    assert!(
        ids[..first_protocol]
            .iter()
            .all(|id| id.starts_with("wordpress."))
    );
    assert!(
        ids[first_protocol..]
            .iter()
            .all(|id| id.starts_with("protocol."))
    );
}

#[test]
fn off_takes_one_rule_away_and_shadow_makes_a_pack_record() {
    let text = r#"schema-version 1
packs {
    use "probes"
    use "protocol" mode="shadow"
    off "probes.dot-env"
}
"#;
    let policy = compiled(text);
    let ids = rule_ids(&policy);
    assert!(!ids.contains(&"probes.dot-env".to_string()));
    assert!(ids.contains(&"probes.repository-folder".to_string()));
    for rule in &policy.rules {
        let pack = packs::named(rule.id.split('.').next().unwrap()).unwrap();
        let own = pack
            .pack
            .rules
            .iter()
            .find(|one| rule.id.ends_with(&one.id))
            .unwrap();
        let written = own.mode == arkgate_config::model::Mode::Shadow;
        let expected = written || rule.id.starts_with("protocol.");
        assert_eq!(
            rule.mode == arkgate_engine::decision::Mode::Shadow,
            expected,
            "{}",
            rule.id
        );
    }
}

#[test]
fn an_exception_can_name_a_rule_of_a_pack() {
    let text = r#"schema-version 1
packs {
    use "scanners"
}
exception "own-scanner" expires="2099-01-01" owner="infosec" {
    rule "scanners.tool-user-agent"
    when { ip "203.0.113.0/28" }
}
"#;
    assert_eq!(compiled(text).exceptions.len(), 1);
}

#[test]
fn what_the_block_gets_wrong_is_said() {
    let cases = [
        (
            "packs {\n    use \"nothing-like-this\"\n}",
            "no pack and no folder `nothing-like-this`",
        ),
        (
            "packs {\n    use \"probes\"\n    use \"probes\"\n}",
            "named more than once",
        ),
        (
            "packs {\n    use \"default\"\n    use \"probes\"\n}",
            "named more than once",
        ),
        (
            "packs {\n    use \"probes\"\n    off \"probes.no-such-rule\"\n}",
            "is no rule of a pack",
        ),
        (
            "packs {\n    use \"probes\"\n    off \"scanners.tool-header\"\n}",
            "is no rule of a pack",
        ),
        (
            "packs {\n    use \"probes\"\n    off \"probes.dot-env\" \"probes.dot-env\"\n}",
            "more than once",
        ),
        (
            "packs {\n    use \"probes\" mode=\"enforce\"\n}",
            "only \"shadow\" can be set",
        ),
        ("packs {\n    off \"probes.dot-env\"\n}", "names no pack"),
        (
            "rule \"probes.dot-env\" {\n    when { path exact=\"/x\" }\n    action \"block\" status=403 reason=\"X\"\n}\npacks {\n    use \"probes\"\n}",
            "duplicate rule identifier `probes.dot-env`",
        ),
    ];
    for (body, expected) in cases {
        let message = refused(&format!("schema-version 1\n{body}\n"));
        assert!(message.contains(expected), "{body}\n{message}");
    }
}

#[test]
fn the_block_reads_the_same_in_every_format() {
    let text = "schema-version 1\npacks {\n    use \"default\"\n    use \"wordpress\" mode=\"shadow\"\n    off \"probes.dot-env\" \"scanners.tool-header\"\n}\n";
    let model = policy(text);
    let hash = policy_hash(&compiled(text)).unwrap();
    for format in [Format::Kdl, Format::Json, Format::Toml] {
        let written = formats::serialize(format, &model).unwrap();
        let back = formats::parse(format, &written).unwrap();
        assert_eq!(back, model, "{format:?}\n{written}");
        let again = compile(&back, Path::new(".")).unwrap();
        assert_eq!(policy_hash(&again).unwrap(), hash, "{format:?}");
    }
}

/// A change that makes a pack wrong.
type Change<'a> = &'a dyn Fn(&mut arkgate_config::pack::Pack);

#[test]
fn the_check_names_what_is_wrong_with_a_pack() {
    let good = packs::named("protocol").unwrap().pack.clone();
    let broken = |change: Change| {
        let mut pack = good.clone();
        change(&mut pack);
        packs::check(&pack)
            .iter()
            .map(|one| format!("{}: {}", one.location, one.message))
            .collect::<Vec<_>>()
            .join("\n")
    };
    let cases: [(Change, &str); 10] = [
        (&|pack| pack.pack = "default".into(), "no name of a folder"),
        (&|pack| pack.pack = "Bad Name".into(), "the name of a pack"),
        (&|pack| pack.version = "1.0".into(), "MAJOR.MINOR.PATCH"),
        (&|pack| pack.license = "MIT".into(), "or Apache-2.0 only"),
        (&|pack| pack.rules.clear(), "1 to 64 rules"),
        (
            &|pack| pack.rules[1].id = pack.rules[0].id.clone(),
            "used more than once",
        ),
        (
            &|pack| pack.rules[1].action.reason = pack.rules[0].action.reason.clone(),
            "one code names one rule",
        ),
        (
            &|pack| pack.tests.retain(|test| test.expect.reason.is_some()),
            "leaves alone",
        ),
        (
            &|pack| pack.tests.retain(|test| test.expect.reason.is_none()),
            "a request that it matches",
        ),
        (
            &|pack| {
                pack.rules[0].when = arkgate_config::model::Condition::AddressList("mine".into());
            },
            "an address list",
        ),
    ];
    for (index, (change, expected)) in cases.iter().enumerate() {
        let message = broken(change);
        assert!(message.contains(expected), "case {index}: {message}");
    }
}

#[test]
fn a_test_of_a_pack_that_expects_the_wrong_answer_fails_the_check() {
    let mut pack = packs::named("protocol").unwrap().pack.clone();
    let spared = pack
        .tests
        .iter_mut()
        .find(|test| test.expect.reason.is_none())
        .unwrap();
    spared.request.method = "TRACE".into();
    let found = packs::check(&pack);
    assert_eq!(found.len(), 1, "{found:#?}");
    assert!(
        found[0].message.contains("PROTOCOL_DEBUG_METHOD"),
        "{found:#?}"
    );
}

#[test]
fn a_pack_file_has_nothing_hidden_and_nothing_unknown() {
    let hidden = "pack \"x\" version=\"1.0.0\" {\n    title \"t\"\n    description \"d\"\n    author \"a\"\n    license \"Apache-2.0\"\n}\n/- rule \"gone\" {\n}\n";
    let error = formats::parse_pack(Format::Kdl, hidden).unwrap_err();
    assert!(
        format!("{error:?}").contains("nothing behind /-"),
        "{error:?}"
    );
    let unknown = "pack \"x\" version=\"1.0.0\" {\n    title \"t\"\n    description \"d\"\n    author \"a\"\n    license \"Apache-2.0\"\n}\nroute \"r\" {\n}\n";
    let error = formats::parse_pack(Format::Kdl, unknown).unwrap_err();
    assert!(
        format!("{error:?}").contains("unknown top-level node `route`"),
        "{error:?}"
    );
    let error = formats::parse_pack(Format::Kdl, "rule \"r\" {\n}\n").unwrap_err();
    assert!(
        format!("{error:?}").contains("about") || format!("{error:?}").contains("pack"),
        "{error:?}"
    );
}
