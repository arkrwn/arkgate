//! The model of a split in the process file: a name that
//! stands for 2 to 4 pools or single upstreams with weights, for a canary.
//! This module reads and checks it. `assign` gives a request its side, see
use super::model::{line, named};
use crate::{config::Config, snapshot::Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::HashSet,
    io::Read,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::Path,
};

/// Most splits of one process.
pub const MAX_SPLITS: usize = 32;
/// Most targets of one split. The fewest are 2.
pub const MAX_TARGETS: usize = 4;
/// The largest weight of a target. The smallest is 0, which gets nothing.
pub const MAX_WEIGHT: u32 = 10000;
/// The bytes of a `split-key` file: a key of at least 32, and a ceiling
/// so that a wrong file is not read as a key.
const KEY_BYTES: std::ops::RangeInclusive<u64> = 32..=4096;

/// `split name="app" { to "stable" weight=95; to "canary" weight=5 }`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct Split {
    pub name: String,
    /// What of a request decides its side.
    #[serde(default)]
    pub key: Key,
    /// A new value deals every client again.
    #[serde(default)]
    pub epoch: u32,
    /// In the order of the file. The first is the stable one.
    pub targets: Vec<To>,
}

/// The value of a request that a split hashes. No header, cookie, query
/// or path can be named.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum Key {
    /// The client address as the trust settings resolved it.
    #[default]
    Client,
    /// The subject of a JWT that the route verified.
    Subject,
}

/// One side of a split.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct To {
    /// The name of a pool or of a single upstream that is no honeypot.
    pub upstream: String,
    /// Its share, 0 to 10000 parts of the sum of all weights.
    pub weight: u32,
}

/// `split name="app" { ... }`, as the object that serde reads.
pub(crate) fn kdl_split(node: &kdl::KdlNode) -> Result<Value> {
    let (values, mut split) = line(node)?;
    if !values.is_empty() {
        return Err("a split takes a name and a block".into());
    }
    // As for a pool: the targets come from the block, never from a
    // property, which would be lost when the block is read.
    if split
        .keys()
        .any(|key| !matches!(key.as_str(), "name" | "key" | "epoch"))
    {
        return Err(format!("{} takes no such property", named("split", &split)).into());
    }
    let mut targets = Vec::new();
    for child in node.children().map_or(&[][..], |c| c.nodes()) {
        let (mut values, mut to) = line(child)?;
        let known = to.keys().all(|key| key == "weight");
        if child.name().value() != "to" || child.children().is_some() || values.len() != 1 || !known
        {
            return Err("a split has lines of the form: to \"name\" weight=1".into());
        }
        to.insert("upstream".into(), values.remove(0));
        targets.push(Value::Object(to));
    }
    split.insert("targets".into(), Value::Array(targets));
    Ok(Value::Object(split))
}

/// Checks the splits of a process file, after its upstreams and pools.
pub(crate) fn check(cfg: &Config) -> Result<()> {
    if cfg.splits.len() > MAX_SPLITS {
        return Err("at most 32 splits".into());
    }
    if cfg
        .split_key
        .as_ref()
        .is_some_and(|k| k.as_os_str().is_empty())
    {
        return Err("split-key needs a file".into());
    }
    // What a split can name: a pool, or a single upstream of the
    // application. A honeypot and another split are never a target.
    let single = cfg.upstreams.iter().filter(|u| !u.honeypot);
    let pooled = cfg.pools.iter().map(|p| p.name.as_str());
    let sides: HashSet<&str> = single.map(|u| u.name.as_str()).chain(pooled).collect();
    // One namespace of names for single upstreams, pools and splits.
    let mut names: HashSet<&str> = cfg.upstreams.iter().map(|u| u.name.as_str()).collect();
    names.extend(cfg.pools.iter().map(|p| p.name.as_str()));
    for split in &cfg.splits {
        let name = split.name.as_str();
        let plain = !name.trim().is_empty() && !name.chars().any(char::is_control);
        if !plain || name.len() > 64 {
            return Err("a split needs a name of at most 64 bytes".into());
        }
        if !names.insert(name) {
            return Err(format!("the name {name} is used twice among upstreams and splits").into());
        }
        if !(2..=MAX_TARGETS).contains(&split.targets.len()) {
            return Err(format!("the split {name} needs 2 to 4 targets").into());
        }
        let mut seen = HashSet::new();
        for to in &split.targets {
            if !sides.contains(to.upstream.as_str()) {
                let text = "names a target that is no pool and no application upstream";
                return Err(format!("the split {name} {text}").into());
            }
            if !seen.insert(to.upstream.as_str()) {
                return Err(format!("the split {name} names a target twice").into());
            }
            if to.weight > MAX_WEIGHT {
                return Err(format!("a weight of the split {name} is 0 to 10000").into());
            }
        }
        if split.targets.iter().all(|to| to.weight == 0) {
            return Err(format!("the split {name} needs a positive weight").into());
        }
    }
    Ok(())
}

/// Checks the file that `split-key` names, without keeping a byte of it and
/// without opening it: a regular file, not a symlink, that the user this
/// process runs as owns and can read, readable by nobody else, with a key of
/// at least 32 bytes. The error names the setting and never the content.
pub(crate) fn key_file(path: &Path) -> Result<()> {
    private_file("split-key", path)
}

/// The checks of [`key_file`] for the file of any setting that names a key.
/// `flow-key` is the second one.
pub(crate) fn private_file(setting: &str, path: &Path) -> Result<()> {
    // The link itself, so that a FIFO is a FIFO and a symlink is no file:
    // nothing is opened, and a FIFO does not wait for a writer.
    let found = std::fs::symlink_metadata(path)
        .map_err(|_| format!("the {setting} file cannot be read"))?;
    if found.file_type().is_symlink() {
        return Err(format!("the {setting} is a symlink and not a file").into());
    }
    if !found.is_file() {
        return Err(format!("the {setting} is not a regular file").into());
    }
    let mode = found.permissions().mode();
    if mode & 0o7000 != 0 {
        return Err(format!("the {setting} file must have no set-id or sticky bit").into());
    }
    if mode & 0o077 != 0 {
        let rule = "must be readable by its owner only, mode 600";
        return Err(format!("the {setting} file {rule}").into());
    }
    if mode & 0o400 == 0 {
        return Err(format!("the {setting} file must be readable by its owner").into());
    }
    if nix::unistd::geteuid().as_raw() != found.uid() {
        let rule = "must be owned by the user that runs the proxy";
        return Err(format!("the {setting} file {rule}").into());
    }
    if !KEY_BYTES.contains(&found.len()) {
        return Err(format!("the {setting} file holds 32 to 4096 bytes").into());
    }
    Ok(())
}

/// The bytes of the key file of `setting`, after the checks of
/// [`private_file`]. The file that was checked by its path is the one that
/// is read: a swap to a symlink or another file changes the inode and stops
/// the start here.
pub(crate) fn key_bytes(setting: &str, path: &Path) -> Result<Vec<u8>> {
    private_file(setting, path)?;
    let unread = |_| format!("the {setting} file cannot be read");
    let before = std::fs::symlink_metadata(path).map_err(unread)?;
    let file = std::fs::File::open(path).map_err(unread)?;
    let found = file.metadata().map_err(unread)?;
    let mode = found.permissions().mode();
    if !found.is_file()
        || found.dev() != before.dev()
        || found.ino() != before.ino()
        || found.uid() != nix::unistd::geteuid().as_raw()
        || mode & 0o7000 != 0
        || mode & 0o077 != 0
        || mode & 0o400 == 0
    {
        let rule = "must be a private regular file of its owner";
        return Err(format!("the {setting} file {rule}").into());
    }
    let mut bytes = Vec::new();
    file.take(*KEY_BYTES.end() + 1)
        .read_to_end(&mut bytes)
        .map_err(unread)?;
    if !KEY_BYTES.contains(&(bytes.len() as u64)) {
        return Err(format!("the {setting} file holds 32 to 4096 bytes").into());
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        config::Added,
        upstream::model::tests::{BASE, parse, refusal},
    };
    use arkgate_config::Format;

    /// The sides that the splits of these tests name: the single upstream
    /// `old` of the base file, two pools, a third pool and a honeypot.
    const SIDES: &str = r#"upstream name="stable" { endpoint "10.20.0.1:80" }
upstream name="canary" { endpoint "10.20.0.2:80" }
upstream name="third" { endpoint "10.20.0.3:80" }
upstream name="trap" address="10.20.0.9:80" honeypot=#true
"#;

    fn split(head: &str, lines: &str) -> Result<Config> {
        parse(&format!("{SIDES}split {head} {{ {lines} }}"))
    }

    fn why(head: &str, lines: &str) -> String {
        split(head, lines).expect_err(lines).to_string()
    }

    const TWO: &str = "to \"stable\" weight=95; to \"canary\" weight=5";

    #[test]
    fn a_split_is_read_in_every_format() {
        let cfg = split("name=\"app\" key=\"subject\" epoch=7", TWO).unwrap();
        let app = &cfg.splits[0];
        assert_eq!(
            (app.name.as_str(), app.key, app.epoch),
            ("app", Key::Subject, 7)
        );
        let sides: Vec<_> = app
            .targets
            .iter()
            .map(|to| (to.upstream.as_str(), to.weight))
            .collect();
        assert_eq!(sides, [("stable", 95), ("canary", 5)]);
        let json = serde_json::to_string(&cfg).unwrap();
        assert_eq!(cfg, Config::parse(Format::Json, &json).unwrap());
        assert_eq!(
            cfg,
            Config::parse(Format::Toml, &toml::to_string(&cfg).unwrap()).unwrap()
        );
        // The defaults, and a single upstream as a side.
        let plain = split(
            "name=\"app\"",
            "to \"old\" weight=1; to \"canary\" weight=0",
        )
        .unwrap();
        assert_eq!(
            (plain.splits[0].key, plain.splits[0].epoch),
            (Key::Client, 0)
        );
        // A file without a split is written without a trace of one.
        let none = serde_json::to_string(&parse(SIDES).unwrap()).unwrap();
        assert!(!none.contains("split"), "{none}");
        for epoch in ["0", "4294967295"] {
            assert!(
                split(&format!("name=\"app\" epoch={epoch}"), TWO).is_ok(),
                "{epoch}"
            );
        }
        for head in [
            "name=\"app\" epoch=4294967296",
            "name=\"app\" epoch=-1",
            "name=\"app\" epoch=\"1\"",
            "name=\"app\" key=\"header\"",
            "name=\"app\" key=\"cookie\"",
            "name=\"app\" key=\"Client\"",
            "name=\"app\" key=\"x-user\"",
            "name=\"app\" header=\"x-canary\"",
            "name=\"app\" key=1",
            "\"app\"",
            "",
            "name=\"\"",
            "name=\" \"",
            "name=\"a\\nb\"",
            "(x)name=\"app\"",
        ] {
            assert!(split(head, TWO).is_err(), "{head}");
        }
    }

    #[test]
    fn a_split_has_2_to_4_targets_that_are_pools_or_applications() {
        let to = |names: &[&str]| -> String {
            names
                .iter()
                .map(|name| format!("to \"{name}\" weight=1; "))
                .collect()
        };
        let head = "name=\"app\"";
        assert_eq!(why(head, ""), "the split app needs 2 to 4 targets");
        assert_eq!(
            why(head, &to(&["stable"])),
            "the split app needs 2 to 4 targets"
        );
        assert!(split(head, &to(&["stable", "canary"])).is_ok());
        assert!(split(head, &to(&["stable", "canary", "third", "old"])).is_ok());
        let more = format!("upstream name=\"fifth\" {{ endpoint \"10.20.0.5:80\" }}\n{SIDES}");
        let five = format!(
            "{more}split {head} {{ {} }}",
            to(&["stable", "canary", "third", "old", "fifth"])
        );
        assert_eq!(refusal(&five), "the split app needs 2 to 4 targets");
        assert_eq!(
            why(head, &to(&["stable", "stable"])),
            "the split app names a target twice"
        );
        let no = "the split app names a target that is no pool and no application upstream";
        for name in ["trap", "none", "app", "", "STABLE", " stable"] {
            assert_eq!(why(head, &to(&["stable", name])), no, "{name:?}");
        }
        // A split is never a target of a split.
        let both = format!(
            "{SIDES}split name=\"one\" {{ {TWO} }}\nsplit name=\"two\" {{ to \"one\" weight=1; to \"third\" weight=1 }}"
        );
        assert!(refusal(&both).contains("the split two names a target that is no pool"));
        for lines in [
            "to \"stable\" weight=1; to weight=1",
            "to \"stable\" weight=1; to \"canary\"",
            "to \"stable\" weight=1; to \"canary\" \"third\" weight=1",
            "to \"stable\" weight=1; to \"canary\" weight=1 header=\"x\"",
            "to \"stable\" weight=1; to \"canary\" weight=1 { }",
            "to \"stable\" weight=1; target \"canary\" weight=1",
            "to \"stable\" weight=1; endpoint \"10.20.0.7:80\"",
            "to \"stable\" weight=1; to upstream=\"canary\" weight=1",
        ] {
            assert!(split(head, lines).is_err(), "{lines}");
        }
        assert!(parse(&format!("{SIDES}split name=\"app\"")).is_err());
        assert!(parse(&format!("{SIDES}split name=\"app\" {TWO}")).is_err());
    }

    #[test]
    fn a_weight_of_a_split_is_0_to_10000_and_one_is_positive() {
        let weights =
            |a: &str, b: &str| format!("to \"stable\" weight={a}; to \"canary\" weight={b}");
        let head = "name=\"app\"";
        for (a, b) in [("1", "0"), ("0", "1"), ("10000", "10000"), ("10000", "0")] {
            assert!(split(head, &weights(a, b)).is_ok(), "{a} {b}");
        }
        assert_eq!(
            why(head, &weights("0", "0")),
            "the split app needs a positive weight"
        );
        for (a, b) in [("10001", "1"), ("1", "10001"), ("4294967295", "1")] {
            assert_eq!(
                why(head, &weights(a, b)),
                "a weight of the split app is 0 to 10000"
            );
        }
        for (a, b) in [
            ("-1", "1"),
            ("4294967296", "1"),
            ("\"1\"", "1"),
            ("1.5", "1"),
            ("#true", "1"),
        ] {
            assert!(split(head, &weights(a, b)).is_err(), "{a} {b}");
        }
    }

    #[test]
    fn a_property_of_a_split_is_one_that_it_knows() {
        for head in [
            "name=\"app\" targets=1",
            "name=\"app\" to=1",
            "name=\"app\" \"a\\u{1}b\"=1",
            "name=\"app\" \"k\\ny\"=\"client\"",
        ] {
            let error = why(head, TWO);
            assert!(error.starts_with("the split app "), "{head}: {error}");
            assert!(!error.chars().any(char::is_control), "{head}: {error:?}");
            assert!(error.len() < 100, "{head}: {}", error.len());
        }
        // A target takes its weight as a property and nothing else.
        for lines in [
            "to \"stable\" weight=1 header=\"x\"; to \"canary\" weight=1",
            "to \"stable\" weight=1 \"a\\u{1}b\"=1; to \"canary\" weight=1",
        ] {
            assert_eq!(
                why("name=\"app\"", lines),
                "a split has lines of the form: to \"name\" weight=1",
                "{lines}"
            );
        }
        // The properties that it knows still work.
        assert!(split("name=\"app\" key=\"subject\" epoch=1", TWO).is_ok());
    }

    #[test]
    fn a_split_key_needs_a_split() {
        let cfg = parse("split-key \"split.key\"").unwrap();
        let reason = "the file has a split-key and no split";
        assert_eq!(cfg.unserved().unwrap(), reason);
        let error = crate::service::serve(cfg).unwrap_err();
        assert_eq!(
            error.downcast_ref::<crate::config::Unserved>(),
            Some(&crate::config::Unserved::new(reason.to_owned()))
        );
    }

    #[test]
    fn names_are_one_namespace_and_splits_are_bounded() {
        for name in ["old", "stable", "trap"] {
            let error = why(&format!("name=\"{name}\""), TWO);
            assert!(
                error.contains("is used twice among upstreams and splits"),
                "{error}"
            );
        }
        let many = |count: usize| -> String {
            let one = |i: usize| format!("split name=\"s{i}\" {{ {TWO} }}\n");
            format!("{SIDES}{}", (0..count).map(one).collect::<String>())
        };
        assert_eq!(parse(&many(MAX_SPLITS)).unwrap().splits.len(), 32);
        assert_eq!(refusal(&many(MAX_SPLITS + 1)), "at most 32 splits");
        let twice = format!("{}split name=\"s0\" {{ {TWO} }}", many(1));
        assert!(refusal(&twice).contains("the name s0 is used twice"));
        assert!(split(&format!("name=\"{}\"", "n".repeat(64)), TWO).is_ok());
        assert!(split(&format!("name=\"{}\"", "n".repeat(65)), TWO).is_err());
    }

    #[test]
    fn a_split_is_served_and_a_snapshot_cannot_take_its_name() {
        let cfg = split("name=\"app\"", TWO).unwrap();
        assert_eq!(cfg.unserved(), None);
        assert_eq!(cfg.peer("app", false), None);
        assert_eq!(cfg.peer("app", true), None);
        let added = |name: &str, honeypot| Added {
            name: name.into(),
            address: "10.20.0.77:80".parse().unwrap(),
            honeypot,
        };
        for honeypot in [false, true] {
            let error = cfg.check_upstreams(&[added("app", honeypot)]).unwrap_err();
            assert_eq!(
                error.to_string(),
                "the upstream app is a split of the process file"
            );
            assert!(cfg.check_upstreams(&[added("new", honeypot)]).is_ok());
        }
        // A listener can name a split as its fixed upstream.
        let fixed = BASE.replace("mode=\"gateway\"", "mode=\"waf\" fixed=\"app\"");
        let text = format!("{fixed}{SIDES}split name=\"app\" {{ {TWO} }}\n");
        assert!(Config::parse(Format::Kdl, &text).is_ok());
    }

    #[test]
    fn the_split_key_is_a_private_file_with_at_least_32_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("arkgate.kdl");
        std::fs::write(&file, format!("{BASE}{SIDES}split-key \"split.key\"\n")).unwrap();
        let key = dir.path().join("split.key");
        let secret = "k".repeat(32);
        let put = |bytes: &[u8], mode: u32| {
            // A file that its owner cannot write is replaced, not written.
            let _ = std::fs::remove_file(&key);
            std::fs::write(&key, bytes).unwrap();
            std::fs::set_permissions(&key, std::fs::Permissions::from_mode(mode)).unwrap();
            Config::load(&file).map_err(|error| error.to_string())
        };
        assert_eq!(
            Config::load(&file).unwrap_err().to_string(),
            "the split-key file cannot be read"
        );
        let cfg = put(secret.as_bytes(), 0o600).unwrap();
        assert_eq!(cfg.split_key.as_deref(), Some(key.as_path()));
        // The file is owned by the user that runs this test, which is the
        // owner check. A file of another user needs root, so it is not made
        // here.
        assert_eq!(
            std::fs::metadata(&key).unwrap().uid(),
            nix::unistd::geteuid().as_raw()
        );
        // The key is in no form of the configuration, only its place.
        assert!(!format!("{cfg:?}{}", serde_json::to_string(&cfg).unwrap()).contains(&secret));
        assert!(put(secret.as_bytes(), 0o400).is_ok());
        assert!(put(&[7; 4096], 0o600).is_ok());
        for mode in [0o640, 0o604, 0o644, 0o660, 0o606, 0o610, 0o601, 0o777] {
            let error = put(secret.as_bytes(), mode).unwrap_err();
            assert!(
                error.contains("readable by its owner only"),
                "{mode:o}: {error}"
            );
            assert!(!error.contains(&secret));
        }
        // The owner must be able to read it, and it is no program: a
        // set-id or sticky bit is refused too.
        for mode in [0o000, 0o200, 0o100, 0o300] {
            assert_eq!(
                put(secret.as_bytes(), mode).unwrap_err(),
                "the split-key file must be readable by its owner",
                "{mode:o}"
            );
        }
        for mode in [0o4600, 0o2600, 0o1600, 0o7400] {
            assert_eq!(
                put(secret.as_bytes(), mode).unwrap_err(),
                "the split-key file must have no set-id or sticky bit",
                "{mode:o}"
            );
        }
        // A symlink is refused, also to a file that would pass.
        let target = dir.path().join("target.key");
        std::fs::write(&target, secret.as_bytes()).unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600)).unwrap();
        let _ = std::fs::remove_file(&key);
        std::os::unix::fs::symlink(&target, &key).unwrap();
        assert_eq!(
            Config::load(&file).unwrap_err().to_string(),
            "the split-key is a symlink and not a file"
        );
        std::fs::remove_file(&key).unwrap();
        for size in [0, 1, 31, 4097] {
            let error = put(&vec![b'k'; size], 0o600).unwrap_err();
            assert_eq!(error, "the split-key file holds 32 to 4096 bytes", "{size}");
        }
        std::fs::remove_file(&key).unwrap();
        std::fs::create_dir(&key).unwrap();
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(
            Config::load(&file).unwrap_err().to_string(),
            "the split-key is not a regular file"
        );
        // Named once, and never without a file.
        assert!(parse("split-key \"a\"\nsplit-key \"b\"").is_err());
        assert!(parse("split-key \"\"").is_err());
        assert!(parse("split-key").is_err());
        assert!(parse("split-key \"a\"").is_ok());
    }
}
