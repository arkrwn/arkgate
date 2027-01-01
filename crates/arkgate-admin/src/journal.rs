//! The admin audit log: one JSON line per action, in a file that only grows.

use crate::{Result, now};
use serde::{Deserialize, Serialize};
use std::{
    fs::{File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    net::IpAddr,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    sync::Mutex,
};

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Entry {
    pub time: u64,
    pub who: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer: Option<IpAddr>,
    pub action: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub target: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detail: String,
    /// The contact (an address) that a sign-in with the provider gave. It is
    /// a field of its own, so that nothing has to be parsed out of the
    /// detail to hide it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contact: Option<String>,
    /// The subject that a sign-in provider claimed. Some providers put an
    /// address there, so it is handled like the contact.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
}

/// What an entry holds that only a person who manages accounts may read.
#[derive(Default)]
pub struct Private<'a> {
    pub contact: Option<&'a str>,
    pub subject: Option<&'a str>,
}

pub struct Journal {
    path: PathBuf,
    file: Mutex<File>,
}

/// How much of the end of the file is read for display at first. A window
/// that holds fewer entries than asked for grows, up to `MOST_TAIL`.
const TAIL: u64 = 256 * 1024;
const MOST_TAIL: u64 = 16 * 1024 * 1024;
/// What one line holds of each free field. More is cut, with a marker.
const MAX_WHO: usize = 80;
const MAX_ACTION: usize = 64;
const MAX_TARGET: usize = 200;
const MAX_DETAIL: usize = 1000;
const MAX_CONTACT: usize = 200;
const MAX_SUBJECT: usize = 200;
/// The longest line that `write` can produce: every character of every field
/// is a control character, which JSON escapes to six bytes, plus the keys,
/// the time and the address. `latest()` reads lines up to this length, so it
/// never skips a line that `write` made.
pub(crate) const MAX_LINE: usize =
    (MAX_WHO + MAX_ACTION + MAX_TARGET + MAX_DETAIL + MAX_CONTACT + MAX_SUBJECT) * 6 + 512;

/// Cuts a text to `most` characters and says so.
fn cut(text: &str, most: usize) -> String {
    if text.chars().count() <= most {
        return text.to_owned();
    }
    let mut short: String = text.chars().take(most.saturating_sub(3)).collect();
    short.push_str("...");
    short
}

impl Journal {
    pub fn open(state: &Path) -> Result<Self> {
        let path = state.join("audit.jsonl");
        let file = OpenOptions::new()
            .append(true)
            .create(true)
            .mode(0o600)
            .open(&path)?;
        Ok(Self {
            path,
            file: Mutex::new(file),
        })
    }

    /// The file of the log, for a reader that follows it.
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// Returns only after the line is on disk. A caller that is about to
    /// change something does not go on when this fails.
    pub fn write(
        &self,
        who: &str,
        peer: Option<IpAddr>,
        action: &str,
        target: impl ToString,
        detail: &str,
    ) -> Result<()> {
        self.write_with(who, peer, action, target, detail, Private::default())
    }

    /// The same with a contact and a subject, which have fields of their own.
    pub fn write_with(
        &self,
        who: &str,
        peer: Option<IpAddr>,
        action: &str,
        target: impl ToString,
        detail: &str,
        private: Private<'_>,
    ) -> Result<()> {
        let mut line = serde_json::to_vec(&Entry {
            time: now(),
            who: cut(who, MAX_WHO),
            peer,
            action: cut(action, MAX_ACTION),
            target: cut(&target.to_string(), MAX_TARGET),
            detail: cut(detail, MAX_DETAIL),
            contact: private.contact.map(|c| cut(c, MAX_CONTACT)),
            subject: private.subject.map(|c| cut(c, MAX_SUBJECT)),
        })?;
        line.push(b'\n');
        let mut file = self.file.lock().map_err(|_| "audit log failed")?;
        file.write_all(&line)?;
        Ok(file.sync_data()?)
    }

    /// The latest entries, newest first. A line that cannot be read, or that
    /// is too long, is skipped: the lines before it are still shown.
    pub fn latest(&self, count: usize) -> Result<Vec<Entry>> {
        self.latest_in(count, TAIL, MOST_TAIL)
    }

    /// `latest` with the first and the largest window as arguments.
    fn latest_in(&self, count: usize, first: u64, most: u64) -> Result<Vec<Entry>> {
        let mut file = File::open(&self.path)?;
        let length = file.metadata()?.len();
        let mut window = first;
        loop {
            let start = length.saturating_sub(window);
            // One byte before the window says whether it starts on the start
            // of a line. Only then is its first line whole.
            let from = start.saturating_sub(1);
            file.seek(SeekFrom::Start(from))?;
            let mut bytes = Vec::new();
            (&mut file).take(length - from).read_to_end(&mut bytes)?;
            let whole = start == 0 || bytes.first() == Some(&b'\n');
            let body = if start == 0 { &bytes[..] } else { &bytes[1..] };
            let text = String::from_utf8_lossy(body);
            let mut lines = text.lines();
            if !whole {
                lines.next();
            }
            let entries: Vec<Entry> = lines
                .rev()
                .filter(|line| line.len() <= MAX_LINE)
                .filter_map(|line| serde_json::from_str::<Entry>(line).ok())
                .map(legacy)
                .take(count)
                .collect();
            if entries.len() >= count || start == 0 || window >= most {
                return Ok(entries);
            }
            window *= 4;
        }
    }
}

/// An entry that an older version wrote has the contact inside its detail as
/// `claimed subject "..", contact ".."`. It is read back into the field, from
/// the start of the text and through the quotes, so that a subject that
/// contains the word `contact` changes nothing.
pub(crate) fn legacy(mut entry: Entry) -> Entry {
    // Only a sign-in was ever written in that form. The detail of another
    // action is text that a person typed (the summary of a proposal, the
    // note of a rejection) and is never taken apart, or its author could
    // hide it by starting it with the same words.
    if entry.action == "sign-in"
        && entry.contact.is_none()
        && entry.subject.is_none()
        && let Some((detail, subject, contact)) = split_legacy(&entry.detail)
    {
        entry.detail = detail;
        entry.subject = Some(subject);
        entry.contact = contact;
    }
    entry
}

/// The end of a quoted string that starts at `from` (after its opening
/// quote), as a Rust debug string writes it.
pub(crate) fn closing_quote(text: &str, from: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut at = from;
    while at < bytes.len() {
        match bytes[at] {
            b'\\' => at += 2,
            b'"' => return Some(at),
            _ => at += 1,
        }
    }
    None
}

/// What a debug string wrote for a quote or a backslash, written back.
fn unquote(text: &str) -> String {
    text.replace("\\\"", "\"").replace("\\\\", "\\")
}

/// Splits `claimed subject "S"[, contact "C"][, groups ...]`, from the start
/// of the text and through the quotes. A part that was cut before its closing
/// quote runs to the end of the text.
fn split_legacy(detail: &str) -> Option<(String, String, Option<String>)> {
    const SUBJECT: &str = "claimed subject \"";
    const CONTACT: &str = ", contact \"";
    let first = detail.strip_prefix(SUBJECT)?;
    let Some(end) = closing_quote(first, 0) else {
        return Some((String::new(), unquote(first), None));
    };
    let subject = unquote(&first[..end]);
    let rest = &first[end + 1..];
    let Some(rest) = rest.strip_prefix(CONTACT) else {
        return Some((rest.trim_start_matches(", ").to_owned(), subject, None));
    };
    let Some(close) = closing_quote(rest, 0) else {
        return Some((String::new(), subject, Some(unquote(rest))));
    };
    let contact = unquote(&rest[..close]);
    Some((
        rest[close + 1..].trim_start_matches(", ").to_owned(),
        subject,
        Some(contact),
    ))
}

#[test]
fn entries_are_appended_and_read_back_newest_first() {
    let dir = tempfile::tempdir().unwrap();
    let journal = Journal::open(dir.path()).unwrap();
    for id in 0..3000 {
        journal
            .write("ada", None, "propose", id, "line\nbreak")
            .unwrap();
    }
    let journal = Journal::open(dir.path()).unwrap();
    journal.write("ben", None, "approve", 7, "").unwrap();
    let latest = journal.latest(200).unwrap();
    assert_eq!(latest.len(), 200);
    assert_eq!(
        (latest[0].who.as_str(), latest[0].target.as_str()),
        ("ben", "7")
    );
    assert_eq!(latest[1].target, "2999");
}

#[test]
fn a_long_field_is_cut_and_an_old_long_line_hides_nothing() {
    use std::{fs, io::Write};
    let dir = tempfile::tempdir().unwrap();
    let journal = Journal::open(dir.path()).unwrap();
    for id in 0..5 {
        journal.write("ada", None, "propose", id, "").unwrap();
    }
    let long = "x".repeat(1 << 20);
    journal
        .write("ada", None, "account-change-failed", &long, &long)
        .unwrap();
    let written = fs::read_to_string(dir.path().join("audit.jsonl")).unwrap();
    assert!(written.len() < 4096, "a field is cut inside write");
    assert!(written.contains("..."));
    // A line of an older version that is far over the cap, then newer ones.
    let mut raw = OpenOptions::new()
        .append(true)
        .open(dir.path().join("audit.jsonl"))
        .unwrap();
    let old = format!("{{\"time\":1,\"who\":\"a\",\"action\":\"b\",\"target\":\"{long}\"}}\n");
    raw.write_all(old.as_bytes()).unwrap();
    raw.write_all(b"not json at all\n").unwrap();
    journal.write("ben", None, "approve", 9, "").unwrap();
    let latest = journal.latest(100).unwrap();
    assert_eq!(latest.len(), 7);
    assert_eq!(latest[0].who, "ben");
    assert_eq!(latest[6].target, "0");
}

#[test]
fn the_contact_and_the_subject_have_their_own_fields_and_an_old_line_is_read_by_its_form() {
    use std::io::Write;
    let dir = tempfile::tempdir().unwrap();
    let journal = Journal::open(dir.path()).unwrap();
    journal
        .write_with(
            "oidc:a",
            None,
            "sign-in",
            "",
            "",
            Private {
                contact: Some("a@b.example"),
                subject: Some("s1"),
            },
        )
        .unwrap();
    let mut raw = OpenOptions::new()
        .append(true)
        .open(dir.path().join("audit.jsonl"))
        .unwrap();
    // A subject that holds the words of the old format.
    let subject = "x\", contact \"evil";
    let detail = format!(
        "claimed subject {subject:?}, contact {:?}, groups ops",
        "real@b.example"
    );
    let line =
        serde_json::json!({"time": 1, "who": "oidc:b", "action": "sign-in", "detail": detail});
    writeln!(raw, "{line}").unwrap();
    let all = journal.latest(10).unwrap();
    assert_eq!(all[0].contact.as_deref(), Some("real@b.example"));
    assert_eq!(all[0].subject.as_deref(), Some(subject));
    assert_eq!(all[0].detail, "groups ops");
    assert_eq!(all[1].contact.as_deref(), Some("a@b.example"));
    assert_eq!(all[1].subject.as_deref(), Some("s1"));
    assert_eq!(all[1].detail, "");
}

#[test]
fn an_old_line_that_was_cut_inside_the_contact_or_the_subject_keeps_nothing_in_the_detail() {
    use std::io::Write;
    let dir = tempfile::tempdir().unwrap();
    let journal = Journal::open(dir.path()).unwrap();
    let mut raw = OpenOptions::new()
        .append(true)
        .open(dir.path().join("audit.jsonl"))
        .unwrap();
    let mut put = |detail: String| {
        let line =
            serde_json::json!({"time": 1, "who": "o", "action": "sign-in", "detail": detail});
        writeln!(raw, "{line}").unwrap();
    };
    // Cut inside the contact: no closing quote.
    put(format!(
        "claimed subject \"s\", contact \"{}...",
        "c".repeat(990)
    ));
    // Cut inside the subject.
    put(format!("claimed subject \"{}...", "s".repeat(990)));
    let all = journal.latest(10).unwrap();
    assert_eq!(all[0].detail, "");
    assert!(all[0].subject.as_deref().unwrap().starts_with("sss"));
    assert_eq!(all[0].contact, None);
    assert_eq!(all[1].detail, "");
    assert_eq!(all[1].subject.as_deref(), Some("s"));
    assert!(all[1].contact.as_deref().unwrap().starts_with("ccc"));
}

#[test]
fn a_detail_that_a_person_typed_is_never_taken_for_the_old_form() {
    let dir = tempfile::tempdir().unwrap();
    let journal = Journal::open(dir.path()).unwrap();
    let typed = [
        r#"claimed subject "x" rotate the keys"#,
        r#"claimed subject "unterminated"#,
        r#"claimed subject "s", contact "c", hidden"#,
    ];
    for (action, detail) in ["propose", "reject", "withdraw"].into_iter().zip(typed) {
        journal.write("ada", None, action, "7", detail).unwrap();
    }
    let all = journal.latest(10).unwrap();
    assert_eq!(all.len(), 3);
    for (entry, detail) in all.iter().rev().zip(typed) {
        assert_eq!(entry.detail, detail, "{}", entry.action);
        assert_eq!(entry.subject, None);
        assert_eq!(entry.contact, None);
    }
}

#[test]
fn the_longest_line_that_write_makes_is_read_back() {
    let dir = tempfile::tempdir().unwrap();
    let journal = Journal::open(dir.path()).unwrap();
    let control = "\u{1}".repeat(2000);
    let peer = Some("2001:db8:ffff:ffff:ffff:ffff:ffff:ffff".parse().unwrap());
    journal
        .write_with(
            &control,
            peer,
            &control,
            &control,
            &control,
            Private {
                contact: Some(&control),
                subject: Some(&control),
            },
        )
        .unwrap();
    journal.write("ada", None, "propose", 1, "").unwrap();
    let all = journal.latest(10).unwrap();
    assert_eq!(all.len(), 2);
    assert!(all[1].detail.starts_with('\u{1}'));
}

#[test]
fn a_window_that_starts_on_a_line_keeps_its_first_line() {
    let dir = tempfile::tempdir().unwrap();
    let journal = Journal::open(dir.path()).unwrap();
    for id in 0..30 {
        journal
            .write("ada", None, "propose", format!("{id:08}"), "")
            .unwrap();
    }
    let length = std::fs::metadata(dir.path().join("audit.jsonl"))
        .unwrap()
        .len();
    let line = length / 30;
    assert_eq!(line * 30, length, "the lines have one length");
    // A window of ten whole lines holds ten entries, not nine.
    let shown = journal.latest_in(10, line * 10, line * 10).unwrap();
    assert_eq!(shown.len(), 10);
    assert_eq!(shown[9].target, "00000020");
}
