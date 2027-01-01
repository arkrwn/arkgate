//! Loads the address lists of the process file. Experimental.
//!
//! The files are read at the start and again whenever one of them changes,
//! checked once a second. A file that cannot be read, is not text, is too
//! large or has no entry that can be read is refused and the list that was
//! loaded before stays in use. A start without a good list is refused.
//!
//! A file that is rewritten in place can be read half written, and a cut line
//! such as `203.0.113.0/2` is a valid, much wider entry. So a file that does
//! not end with a newline is refused, a file that changed less than two
//! seconds ago is read at a later tick, and a file without any entry does not
//! replace a list that has some. Writers should write to a temporary name and
//! rename it into place.
//! Nothing of a file reaches a log, a metric or an error: only the name that
//! the operator wrote in the process file does.

use crate::snapshot::{Result, now};
use arkgate_engine::lists::{self, AddressList, ListError, MAX_FILE_BYTES, MAX_LISTS};
use prometheus::{IntCounterVec, IntGaugeVec, Opts};
use serde::{Deserialize, Serialize};
use std::{
    io::Read,
    os::unix::fs::MetadataExt,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime},
};

/// One list of the process file: `address-list name="edge" path="edge.txt"`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ListFile {
    pub name: String,
    pub path: PathBuf,
    /// The name of the list goes into the audit record of every request
    /// from an address on it, whatever the policy does with the list.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub report: bool,
}

/// The names of the lists with `report`, in the order of the process file.
/// Set once at the start, and empty in a process that has none.
static REPORTED: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();

/// The lists with `report` that hold the address. A process without such a
/// list answers without a lookup, so the setting costs nothing until it is
/// used. Each list costs one walk of its trie, at most 128 steps.
pub fn reported(ip: std::net::IpAddr) -> Vec<String> {
    match REPORTED.get() {
        Some(names) if !names.is_empty() => names
            .iter()
            .filter(|name| lists::contains(name, ip))
            .cloned()
            .collect(),
        _ => Vec::new(),
    }
}

/// Checks the lists of a process file.
pub fn check(files: &[ListFile]) -> Result<()> {
    if files.len() > MAX_LISTS {
        return Err("at most 8 address lists are allowed".into());
    }
    let mut seen = std::collections::HashSet::new();
    for file in files {
        if !lists::valid_name(&file.name) {
            return Err(
                "an address list name is 1 to 64 characters of a-z, 0-9, `.`, `_`, `-`".into(),
            );
        }
        if file.path.as_os_str().is_empty() {
            return Err("an address list needs a path".into());
        }
        if !seen.insert(file.name.as_str()) {
            return Err("an address list name is used twice".into());
        }
    }
    Ok(())
}

type Stamp = (u64, u64, SystemTime, u64);

#[derive(Default)]
struct State {
    entries: AtomicU64,
    skipped: AtomicU64,
    /// Unix seconds of the last good load.
    loaded: AtomicU64,
    /// The last attempt was refused, so the list in use is an older one.
    stale: AtomicBool,
    /// Attempts that were refused since the start.
    refused: AtomicU64,
    /// Files taken because they had waited 5 seconds and not because they
    /// were quiet: a feed that never rests.
    forced: AtomicU64,
}

struct Entry {
    name: String,
    path: PathBuf,
    stamp: Option<Stamp>,
    /// The stamp that the last tick saw of a changed file, and since when the
    /// file has been waiting.
    seen: Option<Stamp>,
    waiting: Option<Instant>,
    state: Arc<State>,
}

/// The files, and what the last read of each did.
pub struct Loader {
    files: Vec<Entry>,
}

enum Failure {
    Unreadable,
    Refused(ListError),
    /// The file does not end with a newline: it may be half written.
    Torn,
}

/// A changed file is taken when two ticks in a row saw the same stamp, or when
/// it has been waiting for this long: a feed that rewrites its file every
/// second must still get through.
const DEFER: Duration = Duration::from_secs(5);

/// The first line of a file that is an empty list on purpose.
const EMPTY_MARK: &[u8] = b"#!empty";

/// What a read gives: the stamp, the list, and whether the first line says
/// that an empty list is meant.
type Loaded = (Stamp, AddressList, bool);

fn read(path: &PathBuf) -> std::result::Result<Loaded, Failure> {
    let file = std::fs::File::open(path).map_err(|_| Failure::Unreadable)?;
    let meta = file.metadata().map_err(|_| Failure::Unreadable)?;
    if !meta.is_file() {
        return Err(Failure::Unreadable);
    }
    let modified = meta.modified().map_err(|_| Failure::Unreadable)?;
    let stamp = (meta.dev(), meta.ino(), modified, meta.len());
    let mut bytes = Vec::new();
    file.take(MAX_FILE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| Failure::Unreadable)?;
    if bytes.last().is_some_and(|last| *last != b'\n') {
        return Err(Failure::Torn);
    }
    let first = bytes.split(|b| *b == b'\n').next().unwrap_or(&[]);
    let marked = first.strip_suffix(b"\r").unwrap_or(first) == EMPTY_MARK;
    let list = AddressList::parse(&bytes).map_err(Failure::Refused)?;
    Ok((stamp, list, marked))
}

impl Loader {
    /// Reads every file. A file that cannot be used is a refused start.
    pub fn start(files: &[ListFile]) -> Result<Self> {
        check(files)?;
        // The first start of a process decides. A test that starts a second
        // loader in the same process keeps the names of the first.
        let _ = REPORTED.set(
            files
                .iter()
                .filter(|file| file.report)
                .map(|file| file.name.clone())
                .collect(),
        );
        let mut loader = Self { files: Vec::new() };
        for file in files {
            let state = Arc::new(State::default());
            let (stamp, list, _) = read(&file.path).map_err(|failure| {
                let why = match failure {
                    Failure::Unreadable => "the file cannot be read".to_owned(),
                    Failure::Refused(error) => error.to_string(),
                    Failure::Torn => "the file does not end with a newline".to_owned(),
                };
                format!("address list {}: {why}", file.name.escape_debug())
            })?;
            Self::publish(&file.name, list, &state);
            loader.files.push(Entry {
                name: file.name.clone(),
                path: file.path.clone(),
                stamp: Some(stamp),
                seen: None,
                waiting: None,
                state,
            });
        }
        Ok(loader)
    }

    fn publish(name: &str, list: AddressList, state: &State) {
        let counts = list.counts();
        lists::install(name, Arc::new(list));
        state
            .entries
            .store(counts.entries as u64, Ordering::Relaxed);
        state
            .skipped
            .store(counts.skipped as u64, Ordering::Relaxed);
        state.loaded.store(now(), Ordering::Relaxed);
        state.stale.store(false, Ordering::Relaxed);
    }

    /// Reads the files that changed. Called about once a second. A refused
    /// file is logged once, and tried again only when it changes.
    pub fn refresh(&mut self) {
        self.refresh_at(Instant::now());
    }

    /// As `refresh`, at a time that the caller names.
    fn refresh_at(&mut self, at: Instant) {
        for entry in &mut self.files {
            let Ok(meta) = std::fs::metadata(&entry.path) else {
                if !entry.state.stale.load(Ordering::Relaxed) {
                    Self::refuse(entry, "the file cannot be read");
                }
                entry.stamp = None;
                continue;
            };
            let Ok(modified) = meta.modified() else {
                continue;
            };
            let stamp = (meta.dev(), meta.ino(), modified, meta.len());
            if entry.stamp == Some(stamp) {
                entry.seen = None;
                entry.waiting = None;
                continue;
            }
            // A file that may be still written is taken when two ticks saw
            // the same stamp, or after DEFER whatever it did meanwhile. It
            // waits as stale, so that a feed that never stops shows.
            let still = entry.seen == Some(stamp);
            let since = *entry.waiting.get_or_insert(at);
            if !still && at.saturating_duration_since(since) < DEFER {
                // Waiting for a quiet moment is not a refusal: the metric
                // `stale` stays as the last read left it.
                entry.seen = Some(stamp);
                continue;
            }
            if !still {
                entry.state.forced.fetch_add(1, Ordering::Relaxed);
            }
            entry.seen = None;
            entry.waiting = None;
            entry.stamp = Some(stamp);
            match read(&entry.path) {
                Ok((_, list, marked))
                    if list.counts().entries == 0
                        && !marked
                        && entry.state.entries.load(Ordering::Relaxed) > 0 =>
                {
                    Self::refuse(entry, "the file has no entry");
                }
                Ok((_, list, _)) => {
                    let was_stale = entry.state.stale.load(Ordering::Relaxed);
                    Self::publish(&entry.name, list, &entry.state);
                    if was_stale {
                        eprintln!(
                            "address list {}: the file is in use again",
                            entry.name.escape_debug()
                        );
                    }
                }
                Err(Failure::Unreadable) => Self::refuse(entry, "the file cannot be read"),
                Err(Failure::Refused(error)) => Self::refuse(entry, &error.to_string()),
                Err(Failure::Torn) => {
                    Self::refuse(entry, "the file does not end with a newline");
                }
            }
        }
    }

    fn refuse(entry: &Entry, why: &str) {
        let first = !entry.state.stale.swap(true, Ordering::Relaxed);
        entry.state.refused.fetch_add(1, Ordering::Relaxed);
        if first {
            eprintln!(
                "address list {}: {why}, the last good list stays in use",
                entry.name.escape_debug()
            );
        }
    }

    /// The metrics of the lists. Without a list there is nothing to show.
    pub fn collector(&self) -> Option<Metrics> {
        if self.files.is_empty() {
            return None;
        }
        let gauge =
            |name: &str, help: &str| IntGaugeVec::new(Opts::new(name, help), &["list"]).ok();
        Some(Metrics {
            states: self
                .files
                .iter()
                .map(|entry| (entry.name.clone(), entry.state.clone()))
                .collect(),
            entries: gauge("arkgate_address_list_entries", "Entries of the list in use")?,
            stale: gauge(
                "arkgate_address_list_stale",
                "1 when the last read of the file was refused and an older list is in use",
            )?,
            forced: IntCounterVec::new(
                Opts::new(
                    "arkgate_address_list_forced_total",
                    "Files that were taken after waiting 5 seconds for a quiet moment, not because they were quiet",
                ),
                &["list"],
            )
            .ok()?,
            refused: gauge(
                "arkgate_address_list_refused",
                "Reads of the file that were refused since the start",
            )?,
            age: gauge(
                "arkgate_address_list_age_seconds",
                "Seconds since the list in use was read",
            )?,
        })
    }
}

/// Read when somebody asks for the metrics.
pub struct Metrics {
    states: Vec<(String, Arc<State>)>,
    entries: IntGaugeVec,
    stale: IntGaugeVec,
    refused: IntGaugeVec,
    forced: IntCounterVec,
    age: IntGaugeVec,
}

impl prometheus::core::Collector for Metrics {
    fn desc(&self) -> Vec<&prometheus::core::Desc> {
        let mut all = self.entries.desc();
        all.extend(self.stale.desc());
        all.extend(self.refused.desc());
        all.extend(self.forced.desc());
        all.extend(self.age.desc());
        all
    }

    fn collect(&self) -> Vec<prometheus::proto::MetricFamily> {
        for (name, state) in &self.states {
            let set = |gauge: &IntGaugeVec, value: u64| {
                gauge
                    .with_label_values(&[name])
                    .set(i64::try_from(value).unwrap_or(i64::MAX));
            };
            set(&self.entries, state.entries.load(Ordering::Relaxed));
            set(&self.stale, u64::from(state.stale.load(Ordering::Relaxed)));
            set(&self.refused, state.refused.load(Ordering::Relaxed));
            let counter = self.forced.with_label_values(&[name]);
            let total = state.forced.load(Ordering::Relaxed);
            counter.inc_by(total.saturating_sub(counter.get()));
            set(
                &self.age,
                now().saturating_sub(state.loaded.load(Ordering::Relaxed)),
            );
        }
        let mut all = self.entries.collect();
        all.extend(self.stale.collect());
        all.extend(self.refused.collect());
        all.extend(self.forced.collect());
        all.extend(self.age.collect());
        all
    }
}

/// The rules under which a fetched list takes the place of a file.
#[derive(Clone, Copy, Debug)]
pub struct Rules {
    /// The fewest entries that the new list has.
    pub min_entries: usize,
    /// A list without an entry is written as an empty list on purpose.
    pub allow_empty: bool,
    /// More lines may be skipped than read.
    pub allow_skipped: bool,
    /// The most that the list may lose against the file in use, in percent
    /// of the entries of that file. 100 is no limit.
    pub max_drop: u8,
}

/// What `replace` did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Replaced {
    /// The file has the same bytes already, and was not touched.
    Unchanged {
        entries: usize,
    },
    Written {
        entries: usize,
        skipped: usize,
    },
}

/// Puts a fetched list in the place of the file at `path`, when it reads as
/// a list and keeps the rules. The file is written beside its place and
/// renamed there, so a proxy never reads half of it, and a refusal leaves
/// the file in use as it was.
pub fn replace(
    path: &std::path::Path,
    bytes: &[u8],
    rules: Rules,
) -> std::result::Result<Replaced, String> {
    use std::io::Write;
    let mut bytes = bytes.to_vec();
    if bytes.last().is_some_and(|last| *last != b'\n') {
        bytes.push(b'\n');
    }
    if bytes.len() > MAX_FILE_BYTES {
        return Err("the list is larger than 16 MiB".into());
    }
    // The mark of an empty list is a word of the operator, never of a feed.
    let first = bytes.split(|b| *b == b'\n').next().unwrap_or(&[]);
    if first.strip_suffix(b"\r").unwrap_or(first) == EMPTY_MARK {
        return Err("the list starts with the mark of an empty list".into());
    }
    let counts = match AddressList::parse(&bytes) {
        Ok(list) => list.counts(),
        Err(ListError::NoEntries) => {
            return Err("no line of the answer is an address or a network".into());
        }
        Err(error) => return Err(error.to_string()),
    };
    if counts.entries == 0 {
        if !rules.allow_empty {
            return Err("the list has no entry, which needs --allow-empty".into());
        }
        bytes = [EMPTY_MARK, b"\n"].concat();
    } else {
        if counts.entries < rules.min_entries {
            return Err(format!(
                "the list has {} entries, fewer than --min-entries",
                counts.entries
            ));
        }
        if counts.skipped > counts.entries && !rules.allow_skipped {
            return Err(format!(
                "{} lines are no address and {} are: this does not look like a list, and needs --allow-skipped when it is one",
                counts.skipped, counts.entries
            ));
        }
    }
    let old = match std::fs::read(path) {
        Ok(old) => Some(old),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(_) => return Err("the file of the list cannot be read".into()),
    };
    if let Some(old) = &old {
        if *old == bytes {
            return Ok(Replaced::Unchanged {
                entries: counts.entries,
            });
        }
        if rules.max_drop < 100
            && let Ok(before) = AddressList::parse(old)
        {
            let before = before.counts().entries;
            let floor = before - before * usize::from(rules.max_drop) / 100;
            if counts.entries < floor {
                return Err(format!(
                    "the list went from {before} to {} entries, more than --max-drop allows",
                    counts.entries
                ));
            }
        }
    }
    let folder = path
        .parent()
        .filter(|folder| !folder.as_os_str().is_empty())
        .unwrap_or(std::path::Path::new("."));
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or("the path of the list has no file name")?;
    let beside = folder.join(format!(".{name}.{}.new", std::process::id()));
    let written = (|| -> std::io::Result<()> {
        let _ = std::fs::remove_file(&beside);
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&beside)?;
        file.write_all(&bytes)?;
        // The proxy reads the new file as it read the old one, also when
        // the command runs with another mask.
        if let Ok(meta) = std::fs::metadata(path) {
            file.set_permissions(meta.permissions())?;
        }
        file.sync_all()?;
        std::fs::rename(&beside, path)?;
        // The name is on the disk when the folder is.
        std::fs::File::open(folder)?.sync_all()
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(&beside);
        return Err("the file of the list cannot be written".into());
    }
    Ok(Replaced::Written {
        entries: counts.entries,
        skipped: counts.skipped,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    fn entry(name: &str, path: &std::path::Path) -> ListFile {
        ListFile {
            report: false,
            name: name.into(),
            path: path.into(),
        }
    }

    fn old(path: &std::path::Path) {
        let file = std::fs::File::options().write(true).open(path).unwrap();
        file.set_modified(SystemTime::now() - Duration::from_secs(60))
            .unwrap();
    }

    fn write(path: &std::path::Path, text: &str) {
        std::fs::write(path, text).unwrap();
        old(path);
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn stale(loader: &Loader) -> bool {
        loader.files[0].state.stale.load(Ordering::Relaxed)
    }

    const RULES: Rules = Rules {
        min_entries: 1,
        allow_empty: false,
        allow_skipped: false,
        max_drop: 100,
    };

    /// The files of a folder, so that a test sees what a call left behind.
    fn names(dir: &std::path::Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn a_fetched_list_takes_the_place_of_the_file_in_one_step() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bad.txt");
        // A first list, where no file was.
        let first = b"# a feed\n198.51.100.7\nnot an address\n203.0.113.0/24";
        assert_eq!(
            replace(&path, first, RULES),
            Ok(Replaced::Written {
                entries: 2,
                skipped: 1
            })
        );
        // The last line gets its end, so the loader does not take it as cut.
        let written = std::fs::read(&path).unwrap();
        assert_eq!(written, [&first[..], b"\n"].concat());
        assert!(AddressList::parse(&written).is_ok());
        // The same list again touches nothing.
        let before = std::fs::metadata(&path).unwrap().modified().unwrap();
        assert_eq!(
            replace(&path, first, RULES),
            Ok(Replaced::Unchanged { entries: 2 })
        );
        assert_eq!(
            std::fs::metadata(&path).unwrap().modified().unwrap(),
            before
        );
        // Another list replaces it and keeps who may read the file.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
        let second = b"198.51.100.8\n";
        assert_eq!(
            replace(&path, second, RULES),
            Ok(Replaced::Written {
                entries: 1,
                skipped: 0
            })
        );
        assert_eq!(std::fs::read(&path).unwrap(), second);
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o640);
        // Nothing stays beside the file.
        assert_eq!(names(dir.path()), ["bad.txt"]);
    }

    #[test]
    fn a_refused_list_leaves_the_file_as_it_was() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bad.txt");
        let old: Vec<u8> = (0..100)
            .flat_map(|n| format!("198.51.100.{n}\n").into_bytes())
            .collect();
        std::fs::write(&path, &old).unwrap();
        let rules = |change: fn(&mut Rules)| {
            let mut rules = RULES;
            change(&mut rules);
            rules
        };
        let ten: Vec<u8> = (0..10)
            .flat_map(|n| format!("203.0.113.{n}\n").into_bytes())
            .collect();
        let page = b"<html>\n<body>\nmoved\n198.51.100.7\n</body>\n</html>\n";
        let mut large = b"198.51.100.7\n".repeat(MAX_FILE_BYTES / 13);
        large.extend_from_slice(&[b'#'; 64]);
        for (bytes, rules, why) in [
            (&b""[..], RULES, "needs --allow-empty"),
            (b"# nothing today\n", RULES, "needs --allow-empty"),
            (
                b"<html>moved</html>\n",
                RULES,
                "no line of the answer is an address",
            ),
            (&page[..], RULES, "this does not look like a list"),
            (
                b"#!empty\n198.51.100.7\n",
                RULES,
                "the mark of an empty list",
            ),
            (
                b"#!empty\r\n",
                rules(|r| r.allow_empty = true),
                "the mark of an empty list",
            ),
            (
                &ten[..],
                rules(|r| r.min_entries = 11),
                "fewer than --min-entries",
            ),
            (
                &ten[..],
                rules(|r| r.max_drop = 89),
                "more than --max-drop allows",
            ),
            (
                &ten[..],
                rules(|r| r.max_drop = 0),
                "more than --max-drop allows",
            ),
            (&large[..], RULES, "larger than 16 MiB"),
        ] {
            let error = replace(&path, bytes, rules).unwrap_err();
            assert!(error.contains(why), "{why}: {error}");
            assert_eq!(std::fs::read(&path).unwrap(), old, "{why}");
            assert_eq!(names(dir.path()), ["bad.txt"], "{why}");
        }
        // The limits are met exactly.
        let ok = |rules| replace(&path, &ten, rules).is_ok();
        assert!(ok(rules(|r| {
            r.min_entries = 10;
            r.max_drop = 90;
        })));
        // A page with one address is a list when the operator says so.
        std::fs::write(&path, &old).unwrap();
        let loose = rules(|r| r.allow_skipped = true);
        assert_eq!(
            replace(&path, page, loose),
            Ok(Replaced::Written {
                entries: 1,
                skipped: 5
            })
        );
    }

    #[test]
    fn an_empty_feed_is_written_as_an_empty_list_only_on_purpose() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bad.txt");
        std::fs::write(&path, "198.51.100.7\n").unwrap();
        let empty = Rules {
            allow_empty: true,
            ..RULES
        };
        assert_eq!(
            replace(&path, b"# nothing today\n", empty),
            Ok(Replaced::Written {
                entries: 0,
                skipped: 0
            })
        );
        // The file holds the mark, which the loader takes as empty on purpose.
        assert_eq!(std::fs::read(&path).unwrap(), b"#!empty\n");
        assert_eq!(
            replace(&path, b"# still nothing\n", empty),
            Ok(Replaced::Unchanged { entries: 0 })
        );
        // And it fills again, whatever the drop limit says about an empty file.
        let strict = Rules {
            max_drop: 0,
            ..RULES
        };
        assert!(replace(&path, b"198.51.100.9\n", strict).is_ok());
        // An empty feed never gets through a drop limit.
        let guarded = Rules {
            allow_empty: true,
            max_drop: 50,
            ..RULES
        };
        let error = replace(&path, b"# nothing\n", guarded).unwrap_err();
        assert!(error.contains("--max-drop"), "{error}");
        assert_eq!(std::fs::read(&path).unwrap(), b"198.51.100.9\n");
    }

    #[test]
    fn a_link_beside_the_file_is_not_written_through() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bad.txt");
        let victim = dir.path().join("victim");
        std::fs::write(&victim, "untouched").unwrap();
        // Somebody put a link where the new file is written first.
        let beside = dir
            .path()
            .join(format!(".bad.txt.{}.new", std::process::id()));
        std::os::unix::fs::symlink(&victim, &beside).unwrap();
        assert!(replace(&path, b"198.51.100.7\n", RULES).is_ok());
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "untouched");
        assert_eq!(std::fs::read(&path).unwrap(), b"198.51.100.7\n");
        assert!(!std::fs::symlink_metadata(&path).unwrap().is_symlink());
        assert_eq!(names(dir.path()), ["bad.txt", "victim"]);
        // A folder that is not there, and a path without a name.
        let nowhere = dir.path().join("missing").join("bad.txt");
        let error = replace(&nowhere, b"198.51.100.7\n", RULES).unwrap_err();
        assert_eq!(error, "the file of the list cannot be written");
    }

    #[test]
    fn a_cut_last_line_does_not_replace_the_list() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("l.txt");
        write(&path, "198.51.100.7\n");
        let mut loader = Loader::start(&[entry("torn-test", &path)]).unwrap();
        assert!(lists::contains("torn-test", ip("198.51.100.7")));
        // The writer got as far as `/2` of `/24`: valid, and half the internet.
        write(&path, "198.51.100.7\n203.0.113.0/2");
        quiet(&mut loader);
        assert!(stale(&loader));
        assert!(!lists::contains("torn-test", ip("203.0.113.9")));
        assert!(!lists::contains("torn-test", ip("64.1.1.1")));
        assert!(lists::contains("torn-test", ip("198.51.100.7")));
        // The finished file is taken at the next change.
        write(&path, "198.51.100.7\n203.0.113.0/24\n");
        quiet(&mut loader);
        assert!(!stale(&loader));
        assert!(lists::contains("torn-test", ip("203.0.113.9")));
        assert!(!lists::contains("torn-test", ip("64.1.1.1")));
    }

    #[test]
    fn a_torn_file_at_the_start_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("l.txt");
        write(&path, "203.0.113.0/2");
        assert!(Loader::start(&[entry("torn-start", &path)]).is_err());
    }

    /// Two ticks with the same stamp: the file is whole and quiet.
    fn quiet(loader: &mut Loader) {
        loader.refresh();
        loader.refresh();
    }

    #[test]
    fn a_file_that_changed_waits_one_tick_and_is_not_stale_meanwhile() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("l.txt");
        write(&path, "198.51.100.7\n");
        let mut loader = Loader::start(&[entry("settle-test", &path)]).unwrap();
        write(&path, "198.51.100.7\n192.0.2.1\n");
        loader.refresh();
        assert!(!lists::contains("settle-test", ip("192.0.2.1")), "one tick");
        assert!(
            !stale(&loader),
            "waiting for a quiet moment is not a refusal"
        );
        loader.refresh();
        assert!(lists::contains("settle-test", ip("192.0.2.1")));
        assert!(!stale(&loader));
        assert_eq!(loader.files[0].state.forced.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn a_feed_that_rewrites_every_second_gets_through_after_five_seconds() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("l.txt");
        write(&path, "198.51.100.7\n");
        let mut loader = Loader::start(&[entry("feed-test", &path)]).unwrap();
        let base = Instant::now();
        let mut loaded_at = None;
        for second in 1..=8u64 {
            // A new stamp every tick: the file grows by one entry.
            let text: String = (0..=second)
                .map(|n| format!("192.0.2.{}\n", n + 1))
                .collect();
            write(&path, &format!("198.51.100.7\n{text}"));
            loader.refresh_at(base + Duration::from_secs(second));
            if loaded_at.is_none() && lists::contains("feed-test", ip("192.0.2.2")) {
                loaded_at = Some(second);
            }
            assert!(!stale(&loader), "a waiting file is not stale at {second}");
        }
        assert_eq!(loaded_at, Some(6), "taken once it has waited 5 seconds");
        // A feed that never rests is visible in a counter of its own.
        assert_eq!(loader.files[0].state.forced.load(Ordering::Relaxed), 1);
        let registry = prometheus::Registry::new();
        registry
            .register(Box::new(loader.collector().unwrap()))
            .unwrap();
        let page = registry
            .gather()
            .iter()
            .flat_map(|family| {
                let name = family.name().to_owned();
                family
                    .get_metric()
                    .iter()
                    .map(move |m| (name.clone(), m.get_counter().get_value() as u64))
                    .collect::<Vec<_>>()
            })
            .collect::<Vec<_>>();
        assert!(
            page.contains(&("arkgate_address_list_forced_total".to_owned(), 1)),
            "{page:?}"
        );
    }

    #[test]
    fn the_marker_makes_an_empty_list_on_purpose() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("l.txt");
        write(&path, "198.51.100.0/24\n");
        let mut loader = Loader::start(&[entry("mark-test", &path)]).unwrap();
        write(&path, "# no marker\n");
        quiet(&mut loader);
        assert!(lists::contains("mark-test", ip("198.51.100.7")), "refused");
        write(&path, "#!empty\n# the feed has nothing to block today\n");
        quiet(&mut loader);
        assert!(!lists::contains("mark-test", ip("198.51.100.7")), "emptied");
        assert!(!stale(&loader));
        assert_eq!(loader.files[0].state.entries.load(Ordering::Relaxed), 0);
        // The marker is the first line and nothing else.
        write(&path, "198.51.100.0/24\n");
        quiet(&mut loader);
        write(&path, "# first\n#!empty\n");
        quiet(&mut loader);
        assert!(
            lists::contains("mark-test", ip("198.51.100.7")),
            "not first"
        );
        write(&path, "#!empty now\n");
        quiet(&mut loader);
        assert!(
            lists::contains("mark-test", ip("198.51.100.7")),
            "not exact"
        );
    }

    #[test]
    fn an_empty_file_does_not_replace_a_list_with_entries() {
        // A deny rule on the list would let everybody in, and a rule with
        // `not { address in-list }` would turn on everybody. The list in use
        // answers the same as before for both.
        for (name, text) in [
            ("empty-zero", ""),
            ("empty-comment", "# nothing yet\n"),
            ("empty-blank", "\n\n"),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("l.txt");
            write(&path, "198.51.100.0/24\n");
            let mut loader = Loader::start(&[entry(name, &path)]).unwrap();
            write(&path, text);
            quiet(&mut loader);
            assert!(stale(&loader), "{name}");
            assert!(
                lists::contains(name, ip("198.51.100.7")),
                "{name}: deny use"
            );
            assert!(
                !lists::contains(name, ip("192.0.2.1")),
                "{name}: not-in-list use"
            );
            assert_eq!(loader.files[0].state.entries.load(Ordering::Relaxed), 1);
        }
    }

    #[test]
    fn an_empty_list_may_start_and_may_fill() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("l.txt");
        write(&path, "# none yet\n");
        let mut loader = Loader::start(&[entry("empty-first", &path)]).unwrap();
        write(&path, "192.0.2.1\n");
        quiet(&mut loader);
        assert!(lists::contains("empty-first", ip("192.0.2.1")));
        assert!(!stale(&loader));
    }
}
