//! `GET /api/v1/audit` with filters and three formats, see
//!
//! The log is read from its end in blocks, so the memory is one block, a
//! line that crosses a block and the entries that match, at most 10000. The
//! rules about who sees what are applied to each entry before anything is
//! compared with it, in every format: a search cannot find a word in a field
//! that the caller may not see.

use super::{Answer, Api, Caller, Held, Reply, Request, failed};
use crate::{
    accounts::Permission,
    journal::{Entry, MAX_LINE, legacy},
    now,
};
use serde_json::json;
use std::{
    fs::File,
    io::{Read, Seek, SeekFrom},
    path::Path,
};

/// What one entry of the log can ask for at most, and the default as before.
pub const MOST: usize = 10_000;
const DEFAULT: usize = 200;
/// One block of the file.
const BLOCK: u64 = 256 * 1024;
/// How much of the file one question reads, at most.
const SCAN: u64 = 128 * 1024 * 1024;
/// The audit log has its own two places for a search, so that it can never
/// take one of the places of Analytics and the map.
const MAX_AUDIT_SEARCHES: usize = 2;
/// How many files one caller takes in a minute, and how often an export is
/// written to the log.
const EXPORTS_PER_MINUTE: u32 = 6;
const KEYS: usize = 1024;

/// What each caller exported lately: when the minute started, how many
/// files, when the log last got an entry for them and how many exports that
/// entry has not yet counted.
#[derive(Default)]
pub struct Exports(std::sync::Mutex<std::collections::HashMap<String, Taken>>);

struct Taken {
    since: u64,
    count: u32,
    written: u64,
    unwritten: u32,
}

impl Exports {
    /// Counts one export of `key`. `Err` is the seconds to wait. `Ok` says
    /// how many exports the log entry stands for, or none when it is not
    /// written this time.
    fn take(&self, key: &str, at: u64) -> Result<Option<u32>, u64> {
        let Ok(mut all) = self.0.lock() else {
            return Ok(Some(1));
        };
        if all.len() >= KEYS && !all.contains_key(key) {
            all.retain(|_, one| at.saturating_sub(one.since) < 60);
        }
        if all.len() >= KEYS && !all.contains_key(key) {
            return Err(60);
        }
        let one = all.entry(key.to_string()).or_insert(Taken {
            since: at,
            count: 0,
            written: 0,
            unwritten: 0,
        });
        if at.saturating_sub(one.since) >= 60 {
            (one.since, one.count) = (at, 0);
        }
        if one.count >= EXPORTS_PER_MINUTE {
            return Err((one.since + 60).saturating_sub(at).max(1));
        }
        one.count += 1;
        if at.saturating_sub(one.written) < 60 && one.written != 0 {
            one.unwritten += 1;
            return Ok(None);
        }
        one.written = at;
        let stands = one.unwritten + 1;
        one.unwritten = 0;
        Ok(Some(stands))
    }
}

/// A clock that went back can put an entry out of order, by this much.
const SKEW: u64 = 3600;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    Json,
    Csv,
    Ndjson,
}

/// The question, from the query of the address.
#[derive(Debug)]
pub struct Filter {
    pub from: Option<u64>,
    pub to: Option<u64>,
    pub actor: Option<String>,
    pub action: Option<String>,
    pub search: Option<String>,
    pub limit: usize,
    pub format: Format,
}

/// Reads `%41` and `+` as a browser writes a query.
fn decode(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        match bytes[at] {
            b'+' => out.push(b' '),
            b'%' => {
                let pair = text.get(at + 1..at + 3)?;
                out.push(u8::from_str_radix(pair, 16).ok()?);
                at += 2;
            }
            other => out.push(other),
        }
        at += 1;
    }
    String::from_utf8(out).ok()
}

impl Filter {
    pub fn parse(query: &str) -> std::result::Result<Self, &'static str> {
        const BAD: &str =
            "The filters of the audit log are from, to, actor, action, q, limit and format.";
        let mut filter = Self {
            from: None,
            to: None,
            actor: None,
            action: None,
            search: None,
            limit: DEFAULT,
            format: Format::Json,
        };
        let mut seen: Vec<&str> = Vec::new();
        for pair in query.split('&').filter(|pair| !pair.is_empty()) {
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            if seen.contains(&key) || query.len() > 1024 {
                return Err(BAD);
            }
            seen.push(key);
            let value = decode(value).ok_or(BAD)?;
            if value.chars().any(char::is_control) {
                return Err(BAD);
            }
            let number = |text: &str| {
                let plain = !text.is_empty()
                    && text.len() <= 12
                    && text.bytes().all(|b| b.is_ascii_digit());
                plain.then(|| text.parse::<u64>().ok()).flatten()
            };
            let text = |most: usize| {
                (!value.is_empty() && value.chars().count() <= most).then(|| value.clone())
            };
            match key {
                "from" => {
                    filter.from =
                        Some(number(&value).ok_or("from is a time in seconds since 1970.")?)
                }
                "to" => {
                    filter.to = Some(number(&value).ok_or("to is a time in seconds since 1970.")?)
                }
                "actor" => {
                    filter.actor = Some(text(80).ok_or("actor is a name of 1 to 80 characters.")?)
                }
                "action" => {
                    filter.action = Some(text(64).ok_or("action is a name of 1 to 64 characters.")?)
                }
                "q" => filter.search = Some(text(80).ok_or("q is a word of 1 to 80 characters.")?),
                "limit" => {
                    let limit = number(&value).and_then(|n| usize::try_from(n).ok());
                    filter.limit = limit
                        .filter(|n| (1..=MOST).contains(n))
                        .ok_or("limit is a number from 1 to 10000.")?;
                }
                "format" => {
                    filter.format = match value.as_str() {
                        "json" => Format::Json,
                        "csv" => Format::Csv,
                        "ndjson" => Format::Ndjson,
                        _ => return Err("format is json, csv or ndjson."),
                    };
                }
                _ => return Err(BAD),
            }
        }
        if filter
            .from
            .zip(filter.to)
            .is_some_and(|(from, to)| from > to)
        {
            return Err("from is after to.");
        }
        Ok(filter)
    }

    /// Whether an entry, as the caller sees it, matches.
    fn matches(&self, entry: &Entry) -> bool {
        if self.from.is_some_and(|from| entry.time < from)
            || self.to.is_some_and(|to| entry.time > to)
            || self.actor.as_ref().is_some_and(|actor| &entry.who != actor)
            || self
                .action
                .as_ref()
                .is_some_and(|action| &entry.action != action)
        {
            return false;
        }
        let Some(word) = &self.search else {
            return true;
        };
        let word = word.to_lowercase();
        let peer = entry.peer.map(|ip| ip.to_string());
        [
            Some(&entry.who),
            Some(&entry.action),
            Some(&entry.target),
            Some(&entry.detail),
            entry.contact.as_ref(),
            entry.subject.as_ref(),
            peer.as_ref(),
        ]
        .into_iter()
        .flatten()
        .any(|field| field.to_lowercase().contains(&word))
    }
}

/// The entries that match, newest first, as `see` leaves them. The second
/// value says that the file was not read to the end of the question.
pub fn search(
    path: &Path,
    filter: &Filter,
    see: impl Fn(&mut Entry),
) -> std::io::Result<(Vec<Entry>, bool)> {
    let mut file = File::open(path)?;
    let length = file.metadata()?.len();
    let mut found = Vec::new();
    let mut end = length;
    let mut carry: Vec<u8> = Vec::new();
    let mut first = true;
    let mut scanned = 0;
    while end > 0 {
        if scanned >= SCAN {
            return Ok((found, true));
        }
        let start = end.saturating_sub(BLOCK);
        file.seek(SeekFrom::Start(start))?;
        let mut block = Vec::with_capacity(usize::try_from(end - start).unwrap_or(0));
        (&mut file).take(end - start).read_to_end(&mut block)?;
        scanned += end - start;
        block.extend_from_slice(&carry);
        let mut lines: Vec<&[u8]> = block.split(|b| *b == b'\n').collect();
        // After the last newline: nothing, or a line that is still written.
        if first {
            lines.pop();
            first = false;
        }
        // Before the first newline of a block that does not start the file:
        // the end of a line that began in the block before.
        let rest = if start > 0 && !lines.is_empty() {
            lines.remove(0).to_vec()
        } else {
            Vec::new()
        };
        for line in lines.into_iter().rev() {
            if line.is_empty() || line.len() > MAX_LINE {
                continue;
            }
            let Ok(entry) = serde_json::from_slice::<Entry>(line) else {
                continue;
            };
            let mut entry = legacy(entry);
            if filter.from.is_some_and(|from| entry.time + SKEW < from) {
                return Ok((found, false));
            }
            see(&mut entry);
            if filter.matches(&entry) {
                found.push(entry);
                if found.len() >= filter.limit {
                    return Ok((found, false));
                }
            }
        }
        carry = rest;
        if carry.len() > 2 * MAX_LINE {
            // A line this long is not one that `write` made.
            carry.clear();
        }
        end = start;
    }
    Ok((found, false))
}

/// A cell that a spreadsheet would read as a formula gets a quote in front.
fn harmless(text: &str) -> String {
    if text.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        format!("'{text}")
    } else {
        text.to_string()
    }
}

/// One cell by RFC 4180: in quotes when it holds a comma, a quote or a line
/// break, with the quotes doubled.
pub fn cell(text: &str) -> String {
    let text: String = harmless(text)
        .chars()
        .map(|c| {
            if c.is_control() && !matches!(c, '\n' | '\r' | '\t') {
                ' '
            } else {
                c
            }
        })
        .collect();
    if text.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", text.replace('"', "\"\""))
    } else {
        text
    }
}

pub const COLUMNS: [&str; 9] = [
    "time", "time_utc", "who", "action", "target", "detail", "peer", "contact", "subject",
];

pub fn csv(entries: &[Entry]) -> String {
    let mut out = COLUMNS.join(",");
    out.push_str("\r\n");
    for entry in entries {
        let cells = [
            entry.time.to_string(),
            crate::syslog::rfc3339(entry.time),
            cell(&entry.who),
            cell(&entry.action),
            cell(&entry.target),
            cell(&entry.detail),
            entry.peer.map(|ip| ip.to_string()).unwrap_or_default(),
            cell(entry.contact.as_deref().unwrap_or("")),
            cell(entry.subject.as_deref().unwrap_or("")),
        ];
        out.push_str(&cells.join(","));
        out.push_str("\r\n");
    }
    out
}

pub fn ndjson(entries: &[Entry]) -> String {
    let mut out = String::new();
    for entry in entries {
        out.push_str(&crate::destinations::json_line(entry));
        out.push('\n');
    }
    out
}

impl Api {
    /// The audit log: filters in the query, three formats.
    pub(super) fn audit_get(&self, request: &Request, caller: &Caller<'_>) -> Answer {
        let filter = Filter::parse(&request.query).map_err(|text| Reply::error(422, text))?;
        let _held = Held::take(&self.audit_searches, MAX_AUDIT_SEARCHES).ok_or_else(|| {
            let mut reply = Reply::error(503, "Busy. Try again in a moment.");
            reply.retry_after = Some(5);
            reply
        })?;
        let exporting = !matches!(filter.format, Format::Json);
        let stands = if exporting {
            self.exports.take(&caller.key, now()).map_err(|wait| {
                let mut reply = Reply::error(429, "Too many exports. Try again in a minute.");
                reply.retry_after = Some(wait);
                reply
            })?
        } else {
            None
        };
        // The contact of a person who signed in through the provider (an
        // address) is for a person who manages accounts. An access token
        // sees neither the contact nor the address of anybody, whatever the
        // permissions of its account: who did what and when, by account
        // name. The same in every format.
        let people = caller.permissions.contains(&Permission::Accounts);
        let (bearer, hidden) = (caller.bearer, !people);
        let see = |entry: &mut Entry| {
            if bearer || hidden {
                entry.contact = None;
                entry.subject = None;
            }
            if bearer {
                entry.peer = None;
            }
        };
        let (entries, cut) = search(self.journal.path(), &filter, see).map_err(failed)?;
        let name = |extension: &str| {
            let stamp: String = crate::syslog::rfc3339(now())
                .chars()
                .filter(char::is_ascii_digit)
                .collect();
            format!("arkgate-audit-{}-{}.{extension}", &stamp[..8], &stamp[8..])
        };
        let (kind, extension, text) = match filter.format {
            Format::Json => {
                return Ok(Reply::new(
                    200,
                    json!({"entries": entries, "truncated": cut}),
                ));
            }
            Format::Csv => ("text/csv; charset=utf-8", "csv", csv(&entries)),
            Format::Ndjson => ("application/x-ndjson", "ndjson", ndjson(&entries)),
        };
        // The export is an action of the person, and it is in the log before
        // the person has the file. At most once a minute for one caller: the
        // entry says how many exports it stands for.
        if let Some(stands) = stands {
            let detail = format!(
                "{} entries{}{}",
                entries.len(),
                if cut { ", not all" } else { "" },
                if stands > 1 {
                    format!(", {stands} exports")
                } else {
                    String::new()
                }
            );
            let format = if extension == "csv" { "csv" } else { "ndjson" };
            self.journal
                .write(
                    &caller.name,
                    Some(caller.peer),
                    "audit-export",
                    format,
                    &detail,
                )
                .map_err(failed)?;
        }
        let mut reply = Reply::new(200, serde_json::Value::Null);
        reply.file = Some(Box::new(super::Download {
            kind,
            name: name(extension),
            bytes: text.into_bytes(),
        }));
        Ok(reply)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::journal::Journal;

    fn entry(who: &str, action: &str, target: &str, detail: &str) -> Entry {
        Entry {
            time: 1_800_000_000,
            who: who.into(),
            peer: Some("203.0.113.9".parse().unwrap()),
            action: action.into(),
            target: target.into(),
            detail: detail.into(),
            contact: Some("ada@example.org".into()),
            subject: Some("SUBJ-1".into()),
        }
    }

    #[test]
    fn the_exports_of_a_caller_are_counted_and_written_once_a_minute() {
        let all = Exports::default();
        assert_eq!(all.take("a", 100), Ok(Some(1)));
        for at in 101..106 {
            assert_eq!(all.take("a", at), Ok(None));
        }
        assert_eq!(all.take("a", 106), Err(54));
        // Another caller is not held back.
        assert_eq!(all.take("b", 106), Ok(Some(1)));
        // The next minute: one entry that stands for the six.
        assert_eq!(all.take("a", 161), Ok(Some(6)));
        assert_eq!(all.take("a", 162), Ok(None));
    }

    #[test]
    fn a_line_separator_in_an_entry_does_not_split_a_line_of_the_export() {
        let one = entry("ada", "propose", "7", "x\u{2028}y\u{85}z");
        let text = ndjson(&[one]);
        assert!(!text.contains(['\u{2028}', '\u{85}']));
        assert_eq!(text.lines().count(), 1);
    }

    #[test]
    fn a_cell_that_a_spreadsheet_would_run_is_made_harmless() {
        for start in ["=1+1", "+1", "-1", "@SUM(A1)", "\tx", "\rx"] {
            assert!(cell(start).trim_matches('"').starts_with('\''), "{start:?}");
        }
        assert_eq!(
            cell("=HYPERLINK(\"http://x\",\"y\")"),
            "\"'=HYPERLINK(\"\"http://x\"\",\"\"y\"\")\""
        );
        assert_eq!(cell("plain"), "plain");
        assert_eq!(cell("a,b"), "\"a,b\"");
        assert_eq!(cell("say \"hi\""), "\"say \"\"hi\"\"\"");
        assert_eq!(cell("two\nlines"), "\"two\nlines\"");
        assert_eq!(cell("bell\u{7}"), "bell ");
        assert_eq!(cell("ünï"), "ünï");
        assert_eq!(cell(""), "");
        // A dash inside the text is not a start.
        assert_eq!(cell("a-b"), "a-b");
    }

    #[test]
    fn the_csv_has_a_fixed_order_and_rfc_4180_lines() {
        let one = entry("ada", "propose", "7", "=cmd|' /C calc'!A0");
        let text = csv(&[one]);
        let mut lines = text.split("\r\n");
        assert_eq!(
            lines.next().unwrap(),
            "time,time_utc,who,action,target,detail,peer,contact,subject"
        );
        assert_eq!(
            lines.next().unwrap(),
            "1800000000,2027-01-15T08:00:00Z,ada,propose,7,'=cmd|' /C calc'!A0,203.0.113.9,ada@example.org,SUBJ-1"
        );
        assert_eq!(lines.next().unwrap(), "");
        assert!(lines.next().is_none());
    }

    #[test]
    fn the_filters_are_strict() {
        let ok =
            Filter::parse("from=10&to=20&actor=ada&action=propose&q=a+b%21&limit=5&format=csv")
                .unwrap();
        assert_eq!(
            (ok.from, ok.to, ok.limit, ok.format),
            (Some(10), Some(20), 5, Format::Csv)
        );
        assert_eq!(ok.search.as_deref(), Some("a b!"));
        assert_eq!(Filter::parse("").unwrap().limit, DEFAULT);
        for bad in [
            "limit=0",
            "limit=10001",
            "limit=-1",
            "limit=x",
            "from=x",
            "from=1&from=2",
            "from=5&to=1",
            "format=xml",
            "actor=",
            "q=%00",
            "q=%zz",
            "other=1",
            "q=%C3",
            &format!("q={}", "a".repeat(81)),
        ] {
            assert!(Filter::parse(bad).is_err(), "{bad}");
        }
        assert!(Filter::parse("limit=10000").is_ok());
    }

    #[test]
    fn the_scan_reads_blocks_from_the_end_and_keeps_the_filters() {
        let dir = tempfile::tempdir().unwrap();
        let journal = Journal::open(dir.path()).unwrap();
        // More than one block of lines, with a long target.
        let target = "t".repeat(180);
        for id in 0..3000 {
            let who = if id % 3 == 0 { "ada" } else { "ben" };
            journal
                .write(who, None, "propose", format!("{id}{target}"), "")
                .unwrap();
        }
        let size = std::fs::metadata(journal.path()).unwrap().len();
        assert!(size > 2 * BLOCK);
        let all = Filter::parse("limit=10000").unwrap();
        let (found, cut) = search(journal.path(), &all, |_| ()).unwrap();
        assert_eq!((found.len(), cut), (3000, false));
        assert!(found[0].target.starts_with("2999") && found[2999].target.starts_with('0'));
        let ada = Filter::parse("actor=ada&limit=10").unwrap();
        let (found, _) = search(journal.path(), &ada, |_| ()).unwrap();
        assert_eq!(found.len(), 10);
        assert!(found.iter().all(|e| e.who == "ada"));
        let word = Filter::parse("q=2998ttt&limit=10").unwrap();
        assert_eq!(search(journal.path(), &word, |_| ()).unwrap().0.len(), 1);
    }

    #[test]
    fn a_search_cannot_find_a_word_in_a_field_that_the_caller_does_not_see() {
        let dir = tempfile::tempdir().unwrap();
        let journal = Journal::open(dir.path()).unwrap();
        journal
            .write_with(
                "oidc:a",
                Some("203.0.113.9".parse().unwrap()),
                "sign-in",
                "",
                "x",
                crate::journal::Private {
                    contact: Some("ada@example.org"),
                    subject: Some("SUBJ-77"),
                },
            )
            .unwrap();
        let hide = |entry: &mut Entry| {
            entry.contact = None;
            entry.subject = None;
            entry.peer = None;
        };
        for word in ["q=ada%40example", "q=203.0.113", "q=SUBJ-77"] {
            let filter = Filter::parse(word).unwrap();
            assert_eq!(
                search(journal.path(), &filter, hide).unwrap().0.len(),
                0,
                "{word}"
            );
            assert_eq!(
                search(journal.path(), &filter, |_| ()).unwrap().0.len(),
                1,
                "{word}"
            );
        }
    }

    #[test]
    fn a_line_in_the_making_and_a_broken_line_are_passed_over() {
        use std::io::Write;
        let dir = tempfile::tempdir().unwrap();
        let journal = Journal::open(dir.path()).unwrap();
        journal.write("ada", None, "propose", 1, "").unwrap();
        let mut raw = std::fs::OpenOptions::new()
            .append(true)
            .open(journal.path())
            .unwrap();
        raw.write_all(b"not json\n").unwrap();
        raw.write_all(b"{\"time\":1,\"who\":\"b\",\"action\":\"x\"")
            .unwrap();
        let (found, _) = search(journal.path(), &Filter::parse("").unwrap(), |_| ()).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].who, "ada");
        let from = Filter::parse("from=4000000000").unwrap();
        assert_eq!(search(journal.path(), &from, |_| ()).unwrap().0.len(), 0);
    }
}
