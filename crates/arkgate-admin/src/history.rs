//! Requests of the past, for the analytics. One file per hour holds a sample
//! of them. Each line is an audit record with the number of requests that it
//! stands for, so that sums stay right when a busy hour is thinned out.

use crate::Result;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    borrow::Cow,
    cmp::Reverse,
    collections::{BTreeMap, HashMap, HashSet},
    fs::{self, File, OpenOptions},
    io::{BufRead, BufReader, BufWriter, Read, Seek, SeekFrom, Write},
    net::IpAddr,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::Mutex,
};

const HOUR: u64 = 3600;
/// Most lines of each kind, allowed and other, in a file of the last day.
const FULL: usize = 10_000;
/// The same for older files.
const OLD: usize = 200;
/// After this long a file is thinned out to `OLD`.
const RECENT: u64 = 25 * HOUR;
/// All files together. The oldest one goes first.
const MAX_BYTES: u64 = 512 << 20;
/// Different values that are told apart per field. The rest is one sum.
const MAX_VALUES: usize = 10_000;
const MAX_STEPS: u64 = 120;
const TOP: usize = 50;
pub const MAX_ROWS: usize = 1000;

pub mod sql;

/// Route, reason and decision of a group of requests.
pub type Group = (String, String, String);

/// The parts of a line that can be filtered and counted.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Seen {
    timestamp: u64,
    weight: Option<f64>,
    replica: Option<String>,
    method: Option<String>,
    protocol: Option<String>,
    host: Option<String>,
    path: Option<String>,
    user_agent: Option<String>,
    referer: Option<String>,
    origin: Option<String>,
    headers: Option<BTreeMap<String, String>>,
    country: Option<String>,
    asn: Option<u32>,
    route: Option<String>,
    peer: Option<String>,
    client: Option<String>,
    policy: Option<String>,
    mode: Option<String>,
    decision: String,
    reasons: Vec<String>,
    shadow_reasons: Vec<String>,
    matched: Vec<String>,
    score: Option<u32>,
    engine_us: u64,
    total_us: u64,
    status: u16,
    /// Requests that were stored before the proxies gave IDs have none.
    trace: Option<String>,
}

impl Seen {
    /// The reason that the metrics of the proxy count this request under.
    fn reason(&self) -> &str {
        let first = self.reasons.first().or(self.shadow_reasons.first());
        first.map_or("NONE", String::as_str)
    }
    fn group(&self) -> Group {
        (
            self.route.clone().unwrap_or_default(),
            self.reason().into(),
            self.decision.clone(),
        )
    }
    fn weight(&self) -> f64 {
        self.weight
            .filter(|w| w.is_finite() && *w >= 0.0)
            .unwrap_or(1.0)
    }
    fn allowed(&self) -> bool {
        self.decision == "allow"
    }

    /// The values of a field. A request without one has the empty value.
    fn values(&self, field: &Field) -> Vec<Cow<'_, str>> {
        fn one(value: &Option<String>) -> Vec<Cow<'_, str>> {
            vec![Cow::Borrowed(value.as_deref().unwrap_or(""))]
        }
        fn many<'a>(values: impl Iterator<Item = &'a String>) -> Vec<Cow<'a, str>> {
            let mut found: Vec<Cow<str>> = Vec::new();
            for value in values {
                if !found.contains(&Cow::Borrowed(value.as_str())) {
                    found.push(Cow::Borrowed(value));
                }
            }
            if found.is_empty() {
                found.push(Cow::Borrowed(""));
            }
            found
        }
        let number = |value: Option<u64>| {
            vec![value.map_or(Cow::Borrowed(""), |v| Cow::Owned(v.to_string()))]
        };
        match field {
            Field::Decision => vec![Cow::Borrowed(&self.decision)],
            Field::Reason => many(self.reasons.iter().chain(&self.shadow_reasons)),
            Field::Cause => vec![Cow::Owned(format!(
                "{}\n{}",
                self.route.as_deref().unwrap_or(""),
                self.reason()
            ))],
            Field::Rule => many(self.matched.iter()),
            Field::Route => one(&self.route),
            Field::Replica => one(&self.replica),
            Field::Method => one(&self.method),
            Field::Protocol => one(&self.protocol),
            Field::Host => one(&self.host),
            Field::Path => one(&self.path),
            Field::UserAgent => one(&self.user_agent),
            Field::Referer => one(&self.referer),
            Field::Origin => one(&self.origin),
            Field::Country => one(&self.country),
            Field::Client => one(&self.client),
            Field::Peer => one(&self.peer),
            Field::Policy => one(&self.policy),
            Field::Mode => one(&self.mode),
            Field::Trace => one(&self.trace),
            Field::Asn => number(self.asn.map(u64::from)),
            Field::Score => number(self.score.map(u64::from)),
            Field::Status => number((self.status > 0).then_some(self.status.into())),
            Field::Duration => number(Some(self.total_us / 1000)),
            Field::Header(name) => {
                let found = self.headers.as_ref().and_then(|all| all.get(name));
                vec![Cow::Borrowed(found.map_or("", String::as_str))]
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
enum Field {
    Decision,
    Reason,
    /// Route and first reason together, as the metrics count them.
    Cause,
    Rule,
    Route,
    Replica,
    Method,
    Protocol,
    Host,
    Path,
    UserAgent,
    Referer,
    Origin,
    Country,
    Client,
    Peer,
    Policy,
    Mode,
    /// The ID that the client got. Each request has its own.
    Trace,
    Asn,
    Score,
    Status,
    /// Whole milliseconds.
    Duration,
    Header(String),
}

const FIELDS: [(&str, Field); 23] = [
    ("decision", Field::Decision),
    ("reason", Field::Reason),
    ("cause", Field::Cause),
    ("rule", Field::Rule),
    ("route", Field::Route),
    ("replica", Field::Replica),
    ("method", Field::Method),
    ("protocol", Field::Protocol),
    ("host", Field::Host),
    ("path", Field::Path),
    ("user_agent", Field::UserAgent),
    ("referer", Field::Referer),
    ("origin", Field::Origin),
    ("country", Field::Country),
    ("client", Field::Client),
    ("peer", Field::Peer),
    ("policy", Field::Policy),
    ("mode", Field::Mode),
    ("trace", Field::Trace),
    ("asn", Field::Asn),
    ("score", Field::Score),
    ("status", Field::Status),
    ("duration", Field::Duration),
];
/// Not worth a list of the most frequent values.
const UNRANKED: [Field; 5] = [
    Field::Cause,
    Field::Score,
    Field::Duration,
    Field::Mode,
    Field::Trace,
];

impl Field {
    fn parse(name: &str) -> Option<Self> {
        if let Some(header) = name.strip_prefix("header:") {
            let valid = !header.is_empty() && header.len() <= 256;
            return valid.then(|| Self::Header(header.to_ascii_lowercase()));
        }
        let found = FIELDS.iter().find(|(known, _)| *known == name);
        found.map(|(_, field)| field.clone())
    }
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
enum Op {
    Is,
    IsNot,
    Contains,
    NotContains,
    StartsWith,
    NotStartsWith,
    AtLeast,
    AtMost,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Filter {
    field: String,
    op: Op,
    /// One of them is enough. The negative operators refuse each of them.
    values: Vec<String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Query {
    /// The last seconds until now. In its place `from` and `to`, in seconds
    /// since 1970.
    last: Option<u64>,
    from: Option<u64>,
    to: Option<u64>,
    group: Option<String>,
    filters: Vec<Filter>,
    /// How many single requests the answer holds.
    rows: usize,
}

#[derive(Debug, Serialize)]
pub struct Series {
    /// None is the sum of everything that has no series of its own.
    pub name: Option<String>,
    pub total: u64,
    pub values: Vec<u64>,
}

#[derive(Debug, Serialize)]
pub struct Answer {
    pub step: u64,
    pub first: u64,
    pub last: u64,
    pub from: u64,
    pub to: u64,
    /// Requests that match, estimated from the stored ones.
    pub total: u64,
    /// How many stored requests that estimate comes from.
    pub stored: u64,
    /// Time of the oldest stored request, whether it matches or not.
    pub oldest: Option<u64>,
    pub decisions: Vec<Series>,
    pub groups: Vec<Series>,
    /// Per field the most frequent values.
    pub top: BTreeMap<String, Vec<(String, u64)>>,
    /// Time in milliseconds that 99% of the inspections took at most.
    pub inspection_ms: Option<f64>,
    pub rows: Vec<Value>,
    /// Where the answer comes from: `files` or `clickhouse`.
    pub storage: &'static str,
    /// ClickHouse is set up and did not answer, so the files did.
    pub degraded: bool,
}

/// A question that was checked, ready for the files or for ClickHouse.
pub struct Plan {
    from: u64,
    to: u64,
    tests: Vec<Test>,
    group: Field,
    rows: usize,
}

/// A value to compare with, ready for many requests.
enum Wanted {
    Text(String),
    Network(IpAddr, u8),
    Number(f64),
}

struct Test {
    field: Field,
    op: Op,
    values: Vec<Wanted>,
}

fn network(text: &str) -> Option<(IpAddr, u8)> {
    let (address, length) = text.split_once('/')?;
    let address: IpAddr = address.parse().ok()?;
    let length: u8 = length.parse().ok()?;
    (length <= if address.is_ipv4() { 32 } else { 128 }).then_some((address, length))
}

fn inside(address: IpAddr, (net, length): (IpAddr, u8)) -> bool {
    let cut = |bits: u128, width: u8| {
        let shift = u32::from(width - length);
        bits.checked_shr(shift).unwrap_or(0)
    };
    match (address, net) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            cut(u32::from(a).into(), 32) == cut(u32::from(b).into(), 32)
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => cut(a.into(), 128) == cut(b.into(), 128),
        _ => false,
    }
}

impl Test {
    fn new(filter: &Filter) -> std::result::Result<Self, String> {
        let name = &filter.field;
        let field = Field::parse(name).ok_or(format!("There is no field {name}."))?;
        if filter.values.is_empty() || filter.values.len() > 50 {
            return Err("A filter needs 1 to 50 values.".into());
        }
        if filter.values.iter().any(|v| v.len() > 512) {
            return Err("A filter value has at most 512 characters.".into());
        }
        // An ID is looked for as a whole. A value of another form is a
        // mistake of the person who asks, and it is not repeated to them.
        let id =
            |v: &String| v.len() == 16 && v.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        if field == Field::Trace && !(filter.op == Op::Is && filter.values.iter().all(id)) {
            return Err(
                "A trace ID is 16 hex digits in lower case, and its only operator is \"is\"."
                    .into(),
            );
        }
        let exact = matches!(filter.op, Op::Is | Op::IsNot);
        let number = matches!(filter.op, Op::AtLeast | Op::AtMost);
        let read = |text: &String| {
            if number {
                let value = text.trim().parse::<f64>().ok().filter(|v| v.is_finite());
                return value
                    .map(Wanted::Number)
                    .ok_or(format!("{text} is not a number."));
            }
            if exact && matches!(field, Field::Client | Field::Peer) && text.contains('/') {
                return network(text)
                    .map(|(address, length)| Wanted::Network(address, length))
                    .ok_or(format!("{text} is not a network such as 192.0.2.0/24."));
            }
            let text = match field {
                Field::Asn if exact => text.trim_start_matches(['A', 'S', 'a', 's']).into(),
                _ if exact => text.clone(),
                _ => text.to_lowercase(),
            };
            Ok(Wanted::Text(text))
        };
        let values = filter
            .values
            .iter()
            .map(read)
            .collect::<std::result::Result<_, _>>()?;
        Ok(Self {
            field,
            op: filter.op,
            values,
        })
    }

    fn fits(&self, seen: &Seen) -> bool {
        let found = seen.values(&self.field);
        let meets = |wanted: &Wanted| {
            found.iter().any(|value| match (wanted, self.op) {
                (Wanted::Network(net, length), _) => {
                    value.parse().is_ok_and(|a| inside(a, (*net, *length)))
                }
                (Wanted::Number(limit), op) => value.parse::<f64>().is_ok_and(|v| match op {
                    Op::AtLeast => v >= *limit,
                    _ => v <= *limit,
                }),
                (Wanted::Text(text), Op::Is | Op::IsNot) => value == text,
                (Wanted::Text(text), Op::StartsWith | Op::NotStartsWith) => {
                    value.to_lowercase().starts_with(text)
                }
                (Wanted::Text(text), _) => value.to_lowercase().contains(text),
            })
        };
        let refuses = matches!(self.op, Op::IsNot | Op::NotContains | Op::NotStartsWith);
        self.values.iter().any(meets) != refuses
    }
}

/// Sums per value, with a limit on the number of values.
#[derive(Default)]
struct Sums {
    found: HashMap<String, f64>,
}

impl Sums {
    fn add(&mut self, value: &str, weight: f64) {
        if let Some(sum) = self.found.get_mut(value) {
            *sum += weight;
        } else if self.found.len() < MAX_VALUES {
            self.found.insert(value.into(), weight);
        }
    }
    fn top(self) -> Vec<(String, u64)> {
        let mut all: Vec<_> = self.found.into_iter().collect();
        all.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        all.truncate(TOP);
        let whole = |(name, sum): (String, f64)| (name, sum.round() as u64);
        all.into_iter().map(whole).collect()
    }
}

/// Courses over time per value.
struct Courses {
    length: usize,
    found: HashMap<String, BTreeMap<usize, f64>>,
    rest: Vec<f64>,
}

impl Courses {
    fn new(length: usize) -> Self {
        Self {
            length,
            found: HashMap::new(),
            rest: vec![0.0; length],
        }
    }
    fn add(&mut self, value: &str, at: usize, weight: f64) {
        if !self.found.contains_key(value) {
            if self.found.len() >= MAX_VALUES {
                self.rest[at] += weight;
                return;
            }
            self.found.insert(value.into(), BTreeMap::new());
        }
        if let Some(course) = self.found.get_mut(value) {
            *course.entry(at).or_default() += weight;
        }
    }
    fn series(mut self) -> Vec<Series> {
        let mut all: Vec<(String, f64, BTreeMap<usize, f64>)> = self
            .found
            .into_iter()
            .map(|(name, course)| (name, course.values().sum(), course))
            .collect();
        all.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        for (_, _, course) in all.iter().skip(TOP) {
            for (at, weight) in course {
                self.rest[*at] += weight;
            }
        }
        all.truncate(TOP);
        let mut series: Vec<Series> = all
            .into_iter()
            .map(|(name, total, course)| {
                let mut values = vec![0; self.length];
                for (at, weight) in course {
                    values[at] = weight.round() as u64;
                }
                Series {
                    name: Some(name),
                    total: total.round() as u64,
                    values,
                }
            })
            .collect();
        let rest: f64 = self.rest.iter().sum();
        if rest > 0.0 {
            series.push(Series {
                name: None,
                total: rest.round() as u64,
                values: self.rest.iter().map(|v| v.round() as u64).collect(),
            });
        }
        series
    }
}

/// The shortest step that covers a period with at most `MAX_STEPS` of them.
fn step(seconds: u64) -> u64 {
    const STEPS: [u64; 12] = [
        5, 10, 30, 60, 300, 900, 1800, 3600, 7200, 10_800, 21_600, 43_200,
    ];
    let fits = |step: &&u64| seconds.div_ceil(**step) <= MAX_STEPS;
    STEPS
        .iter()
        .find(fits)
        .copied()
        .unwrap_or(86_400 * seconds.div_ceil(86_400 * MAX_STEPS))
}

#[derive(Default)]
struct Files {
    /// Lines per hour and kind, for the hours that were written to.
    lines: HashMap<(u64, bool), usize>,
    /// The second of the newest stored event of each replica, and the
    /// request numbers of that second.
    newest: HashMap<String, (u64, HashSet<u64>)>,
    /// The hour of the last cleaning.
    cleaned: u64,
    failing: bool,
}

pub struct History {
    directory: PathBuf,
    days: std::sync::atomic::AtomicU64,
    files: Mutex<Files>,
    /// One search at a time, each may read every file.
    search: Mutex<()>,
}

fn parse(line: &str) -> Option<Seen> {
    serde_json::from_str(line).ok()
}

/// The whole lines of a file. A line that is not text is left out, and so is
/// a last line that the writer has not finished.
fn lines(path: &Path) -> Result<Vec<String>> {
    let file = match File::open(path) {
        Ok(file) => BufReader::with_capacity(1 << 16, file),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error.into()),
    };
    let mut all = Vec::new();
    for line in file.split(b'\n') {
        all.extend(String::from_utf8(line?).ok());
    }
    Ok(all)
}

/// Whether new lines can follow directly. A write that stopped in the middle
/// leaves a line without its end.
fn complete(path: &Path) -> Result<bool> {
    let mut file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(true),
        Err(error) => return Err(error.into()),
    };
    if file.metadata()?.len() == 0 {
        return Ok(true);
    }
    file.seek(SeekFrom::End(-1))?;
    let mut last = [0];
    file.read_exact(&mut last)?;
    Ok(last[0] == b'\n')
}

/// Keeps about `wanted` of the lines of one kind and gives them the weight of
/// the ones that go. Each group of requests keeps its sum and at least one
/// line, spread over its time.
fn thin(all: Vec<String>, wanted: usize) -> Vec<String> {
    let total = all.len().max(1);
    let mut groups: BTreeMap<Group, Vec<(u64, f64, String)>> = BTreeMap::new();
    for line in all {
        if let Some(seen) = parse(&line) {
            let entry = (seen.timestamp, seen.weight(), line);
            groups.entry(seen.group()).or_default().push(entry);
        }
    }
    let mut kept = Vec::new();
    for mut group in groups.into_values() {
        group.sort_by_key(|entry| entry.0);
        let sum: f64 = group.iter().map(|entry| entry.1).sum();
        // Lines that stand for no request have no share to keep.
        if sum <= 0.0 {
            continue;
        }
        let room = (group.len() * wanted).div_ceil(total).max(1);
        let each = sum / room as f64;
        // A line with twice the weight has twice the chance to stay.
        let mut passed = 0.0;
        let mut taken = 0;
        for (time, weight, line) in group {
            passed += weight;
            let reached = ((passed / each + 0.5 + 1e-9).floor() as usize).min(room);
            if reached > taken {
                let weight = (reached - taken) as f64 * each;
                taken = reached;
                if let Ok(mut value) = serde_json::from_str::<Value>(&line) {
                    value["weight"] = Value::from(weight);
                    kept.push((time, value.to_string()));
                }
            }
        }
    }
    kept.sort_by_key(|entry| entry.0);
    kept.into_iter().map(|entry| entry.1).collect()
}

/// Remembers an event as the newest of its replica, if it is.
fn note(newest: &mut HashMap<String, (u64, HashSet<u64>)>, event: &Value) {
    let (Some(replica), Some(time)) = (event["replica"].as_str(), event["timestamp"].as_u64())
    else {
        return;
    };
    let number = event["request_id"].as_u64().unwrap_or(0);
    let entry = newest.entry(replica.into()).or_default();
    if time > entry.0 {
        *entry = (time, HashSet::new());
    }
    if time == entry.0 {
        entry.1.insert(number);
    }
}

impl History {
    fn days(&self) -> u64 {
        self.days.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Requests older than this many days are removed with the next
    /// request that is stored, and are not shown from now on.
    pub fn keep_days(&self, days: u64) {
        self.days.store(days, std::sync::atomic::Ordering::Relaxed);
    }

    pub fn open(state: &Path, days: u64) -> Result<Self> {
        let directory = state.join("history");
        fs::create_dir_all(&directory)?;
        // Paths and addresses of clients are in here.
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))?;
        let history = Self {
            directory,
            days: days.into(),
            files: Mutex::default(),
            search: Mutex::default(),
        };
        // What was stored before this start must not be stored again. Events
        // of the same second are next to the end of an hour at most.
        let mut newest = HashMap::new();
        for hour in history.hours()?.iter().take(2) {
            for line in lines(&history.path(*hour))? {
                if let Ok(event) = serde_json::from_str::<Value>(&line) {
                    note(&mut newest, &event);
                }
            }
        }
        history.files.lock().map_err(|_| "a history failed")?.newest = newest;
        Ok(history)
    }

    fn path(&self, hour: u64) -> PathBuf {
        self.directory.join(format!("{hour}.jsonl"))
    }

    /// The hours that have a file, newest first.
    fn hours(&self) -> Result<Vec<u64>> {
        let mut hours = Vec::new();
        for entry in fs::read_dir(&self.directory)? {
            let name = entry?.file_name();
            let hour = name.to_str().and_then(|n| n.strip_suffix(".jsonl"));
            hours.extend(hour.and_then(|h| h.parse::<u64>().ok()));
        }
        hours.sort_by_key(|hour| Reverse(*hour));
        Ok(hours)
    }

    /// Whether an event of a replica is stored, as far as that can be known
    /// from the time of its newest stored event.
    pub fn has(&self, replica: &str, time: u64, number: u64) -> bool {
        let Ok(files) = self.files.lock() else {
            return false;
        };
        let known = files.newest.get(replica);
        known.is_some_and(|(newest, numbers)| {
            time < *newest || (time == *newest && numbers.contains(&number))
        })
    }

    /// Stores events that have their weight and replica. A disk that is full
    /// must not stop the admin role, so a failure only goes to the log.
    pub fn add(&self, events: &[Value], now: u64) {
        let Ok(mut files) = self.files.lock() else {
            return;
        };
        match self.store(&mut files, events, now) {
            Ok(()) => files.failing = false,
            Err(error) => {
                if !files.failing {
                    eprintln!("admin: cannot store requests for the analytics: {error}");
                }
                files.failing = true;
            }
        }
    }

    fn store(&self, files: &mut Files, events: &[Value], now: u64) -> Result<()> {
        let mut hours: BTreeMap<u64, Vec<(bool, String)>> = BTreeMap::new();
        for event in events {
            let time = event["timestamp"].as_u64().unwrap_or(0);
            // A clock that is wrong would keep its file forever.
            if time > now + HOUR || time + self.days() * 24 * HOUR < now {
                continue;
            }
            note(&mut files.newest, event);
            let line = (event["decision"] == "allow", event.to_string());
            hours.entry(time - time % HOUR).or_default().push(line);
        }
        for (hour, new) in hours {
            let path = self.path(hour);
            if !files.lines.contains_key(&(hour, true)) {
                let mut counts = [0, 0];
                for seen in lines(&path)?.iter().filter_map(|l| parse(l)) {
                    counts[usize::from(seen.allowed())] += 1;
                }
                files.lines.insert((hour, false), counts[0]);
                files.lines.insert((hour, true), counts[1]);
            }
            // A line that a failed write cut off must not swallow the next one.
            let mut text = String::new();
            if !complete(&path)? {
                text.push('\n');
            }
            for (allowed, line) in &new {
                text.push_str(line);
                text.push('\n');
                *files.lines.entry((hour, *allowed)).or_default() += 1;
            }
            let mut options = OpenOptions::new();
            let mut file = options.append(true).create(true).mode(0o600).open(&path)?;
            file.write_all(text.as_bytes())?;
            let full = |allowed| files.lines.get(&(hour, allowed)).is_some_and(|n| *n > FULL);
            if full(true) || full(false) {
                let counts = self.shrink(hour, FULL, FULL / 2)?;
                files.lines.insert((hour, false), counts[0]);
                files.lines.insert((hour, true), counts[1]);
            }
        }
        let hour = now - now % HOUR;
        if files.cleaned != hour {
            self.clean(now)?;
            files.lines.retain(|(h, _), _| h + RECENT > now);
            files.cleaned = hour;
        }
        Ok(())
    }

    /// Thins out each kind that has more than `limit` lines down to `wanted`.
    fn shrink(&self, hour: u64, limit: usize, wanted: usize) -> Result<[usize; 2]> {
        let path = self.path(hour);
        let mut kinds = [Vec::new(), Vec::new()];
        for line in lines(&path)? {
            if let Some(seen) = parse(&line) {
                kinds[usize::from(seen.allowed())].push(line);
            }
        }
        if kinds.iter().all(|kind| kind.len() <= limit) {
            return Ok(kinds.map(|kind| kind.len()));
        }
        let kinds = kinds.map(|kind| {
            if kind.len() > limit {
                thin(kind, wanted)
            } else {
                kind
            }
        });
        let part = self.directory.join("part");
        let mut options = OpenOptions::new();
        let file = options
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&part)?;
        let mut out = BufWriter::new(file);
        for line in kinds.iter().flatten() {
            writeln!(out, "{line}")?;
        }
        out.flush()?;
        fs::rename(part, path)?;
        Ok(kinds.map(|kind| kind.len()))
    }

    fn clean(&self, now: u64) -> Result<()> {
        let mut bytes = 0;
        for hour in self.hours()? {
            let path = self.path(hour);
            let expired = hour + HOUR + self.days() * 24 * HOUR < now;
            if expired || bytes + fs::metadata(&path)?.len() > MAX_BYTES {
                fs::remove_file(path)?;
                continue;
            }
            // `OLD` is what one pass leaves at most per group of requests, so
            // twice as much means that the file was not thinned out yet.
            if hour + RECENT < now {
                self.shrink(hour, OLD * 2, OLD)?;
            }
            bytes += fs::metadata(path)?.len();
        }
        Ok(())
    }

    /// The outer error is a mistake in the question.
    pub fn search(&self, query: &Query, now: u64) -> std::result::Result<Result<Answer>, String> {
        Ok(self.read(&self.plan(query, now)?))
    }

    pub fn plan(&self, query: &Query, now: u64) -> std::result::Result<Plan, String> {
        // `to` is not part of the period, so this second needs the next one.
        let to = query.to.unwrap_or(u64::MAX).min(now + 1);
        let from = match (query.last, query.from) {
            (Some(seconds), None) if query.to.is_none() => to.saturating_sub(seconds),
            (None, Some(from)) => from,
            _ => return Err("Give either the last seconds or a start.".into()),
        };
        // Older requests are not there, and the chart would be empty for them.
        let from = from.max(now.saturating_sub(self.days() * 24 * HOUR));
        if from >= to {
            return Err(
                "The period has to start before it ends, and not before the oldest stored request."
                    .into(),
            );
        }
        if query.filters.len() > 20 {
            return Err("At most 20 filters work at the same time.".into());
        }
        let tests = query
            .filters
            .iter()
            .map(Test::new)
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let group = query.group.as_deref().unwrap_or("decision");
        let group = Field::parse(group).ok_or(format!("There is no field {group}."))?;
        if group == Field::Trace {
            return Err("Requests cannot be grouped by their trace ID.".into());
        }
        Ok(Plan {
            from,
            to,
            tests,
            group,
            rows: query.rows.min(MAX_ROWS),
        })
    }

    pub fn read(&self, plan: &Plan) -> Result<Answer> {
        let (from, to, rows) = (plan.from, plan.to, plan.rows);
        let (tests, group) = (&plan.tests, &plan.group);
        let _one = self.search.lock().map_err(|_| "a search failed")?;
        let step = step(to - from);
        let first = from - from % step;
        let last = (to - 1) - (to - 1) % step;
        let length = ((last - first) / step + 1) as usize;
        let mut decisions = Courses::new(length);
        let mut groups = Courses::new(length);
        let ranked: Vec<&(&str, Field)> = FIELDS
            .iter()
            .filter(|(_, f)| !UNRANKED.contains(f))
            .collect();
        let mut top: Vec<Sums> = ranked.iter().map(|_| Sums::default()).collect();
        let mut headers: BTreeMap<String, Sums> = BTreeMap::new();
        let (mut total, mut stored) = (0.0, 0);
        let mut times: Vec<(u64, f64)> = Vec::new();
        let mut latest: Vec<(u64, u64, String)> = Vec::new();
        let hours = self.hours()?;
        let mut oldest = hours.last().copied();
        for hour in &hours {
            // A cut in the order of the hours: the rest is older.
            if *hour >= to || hour + HOUR <= from {
                continue;
            }
            let mut found = Vec::new();
            for line in lines(&self.path(*hour))? {
                let Some(seen) = parse(&line) else { continue };
                if seen.timestamp < from || seen.timestamp >= to {
                    continue;
                }
                if !tests.iter().all(|test| test.fits(&seen)) {
                    continue;
                }
                let weight = seen.weight();
                let at = ((seen.timestamp - first) / step) as usize;
                total += weight;
                stored += 1;
                decisions.add(&seen.decision, at, weight);
                for value in seen.values(group) {
                    groups.add(&value, at, weight);
                }
                for ((_, field), sums) in ranked.iter().zip(&mut top) {
                    for value in seen.values(field).iter().filter(|v| !v.is_empty()) {
                        sums.add(value, weight);
                    }
                }
                for (name, value) in seen.headers.iter().flatten() {
                    if headers.contains_key(name) || headers.len() < 32 {
                        headers.entry(name.clone()).or_default().add(value, weight);
                    }
                }
                if seen.engine_us > 0 {
                    times.push((seen.engine_us, weight));
                }
                if latest.len() < rows {
                    found.push((seen.timestamp, stored, line));
                }
            }
            // The files are in order, the lines of one file nearly are.
            found.sort_by_key(|entry| Reverse((entry.0, entry.1)));
            found.truncate(rows - latest.len());
            latest.append(&mut found);
        }
        if let Some(hour) = oldest {
            let all = lines(&self.path(hour))?;
            let times = all.iter().filter_map(|l| parse(l));
            oldest = times.map(|s| s.timestamp).min().or(oldest);
        }
        let names = ranked.iter().map(|(name, _)| (*name).to_owned());
        let mut top: BTreeMap<_, _> = names.zip(top.into_iter().map(Sums::top)).collect();
        top.extend(
            headers
                .into_iter()
                .map(|(name, sums)| (format!("header:{name}"), sums.top())),
        );
        times.sort_by_key(|time| time.0);
        let wanted = times.iter().map(|t| t.1).sum::<f64>() * 0.99;
        let mut passed = 0.0;
        let slow = times.iter().find(|(_, weight)| {
            passed += weight;
            passed >= wanted
        });
        Ok(Answer {
            step,
            first,
            last,
            from,
            to,
            total: total.round() as u64,
            stored,
            oldest,
            decisions: decisions.series(),
            groups: groups.series(),
            top,
            inspection_ms: slow.map(|(us, _)| *us as f64 / 1000.0),
            rows: latest
                .iter()
                .filter_map(|(_, _, l)| serde_json::from_str(l).ok())
                .collect(),
            storage: "files",
            degraded: false,
        })
    }
}

/// Route, reason and decision of an event, as the metrics of a proxy count it.
pub fn group(event: &Value) -> Group {
    let text = |value: &Value| value.as_str().unwrap_or("").to_owned();
    let reason = ["reasons", "shadow_reasons"]
        .into_iter()
        .find_map(|k| event[k][0].as_str());
    (
        text(&event["route"]),
        reason.unwrap_or("NONE").into(),
        text(&event["decision"]),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const NOW: u64 = 1_800_000_000;

    fn event(time: u64, path: &str, decision: &str) -> Value {
        let reasons = if decision == "allow" {
            json!([])
        } else {
            json!(["R"])
        };
        json!({"timestamp": time, "request_id": time, "weight": 1.0, "replica": "a",
            "method": "GET", "host": "example.com", "path": path, "status": 200,
            "client": "192.0.2.7", "asn": 64500, "route": "r", "decision": decision,
            "reasons": reasons, "shadow_reasons": [], "matched": ["crs-942100"],
            "user_agent": null, "headers": {"x-app": "One"},
            "engine_us": 100, "total_us": 2500, "score": null})
    }

    fn history() -> (tempfile::TempDir, History) {
        let dir = tempfile::tempdir().unwrap();
        let history = History::open(dir.path(), 31).unwrap();
        (dir, history)
    }

    fn ask(history: &History, query: Value) -> Answer {
        let query = serde_json::from_value(query).unwrap();
        history.search(&query, NOW).unwrap().unwrap()
    }

    #[test]
    fn filters_narrow_down_and_exclude() {
        let (_dir, history) = history();
        history.add(
            &[
                event(NOW - 10, "/a", "allow"),
                event(NOW - 20, "/a/b", "block"),
                event(NOW - 4000, "/c", "allow"),
            ],
            NOW,
        );
        let count = |field: &str, op: &str, values: Value| {
            let filters = json!([{"field": field, "op": op, "values": values}]);
            ask(&history, json!({"last": 86400, "filters": filters})).total
        };
        for (field, op, values, wanted) in [
            ("path", "is", json!(["/a"]), 1),
            ("path", "is", json!(["/a", "/c"]), 2),
            ("path", "is_not", json!(["/a"]), 2),
            ("path", "is_not", json!(["/a", "/c"]), 1),
            ("path", "starts_with", json!(["/A"]), 2),
            ("path", "not_starts_with", json!(["/a"]), 1),
            ("path", "contains", json!(["B"]), 1),
            ("path", "not_contains", json!(["b"]), 2),
            ("client", "is", json!(["192.0.2.0/24"]), 3),
            ("client", "is_not", json!(["192.0.2.0/24"]), 0),
            ("client", "is", json!(["0.0.0.0/0"]), 3),
            ("client", "is", json!(["192.0.2.8/32"]), 0),
            ("client", "is", json!(["2001:db8::/32"]), 0),
            ("asn", "is", json!(["AS64500"]), 3),
            ("status", "at_least", json!(["200"]), 3),
            ("status", "at_most", json!(["199"]), 0),
            ("duration", "at_least", json!(["2"]), 3),
            ("score", "at_least", json!(["0"]), 0),
            ("user_agent", "is", json!([""]), 3),
            ("reason", "is", json!(["R"]), 1),
            ("rule", "contains", json!(["942"]), 3),
            ("header:X-App", "is", json!(["One"]), 3),
            ("header:x-other", "is_not", json!([""]), 0),
        ] {
            assert_eq!(
                count(field, op, values.clone()),
                wanted,
                "{field} {op} {values}"
            );
        }
    }

    /// A proxy with a `behavior` block writes one more field. The history
    /// keeps such a record and finds it by the reason of its stage.
    #[test]
    fn a_record_with_the_behavior_field_is_read() {
        let (_dir, history) = history();
        let mut staged = event(NOW - 10, "/login", "allow");
        staged["shadow_reasons"] = json!(["BHV_AUTH_SEEN"]);
        staged["behavior"] = json!({"mode": "shadow", "entity": "ip",
            "scores": {"auth": 50},
            "stage": {"score": "auth", "level": 1, "action": "detect",
                "reason": "BHV_AUTH_SEEN"},
            "signals": [{"id": "auth-failure-burst", "contribution": 50,
                "confidence": 50, "window_s": 60, "evidence": {"samples": 10}}]});
        history.add(&[staged, event(NOW - 20, "/login", "allow")], NOW);
        let filters = json!([{"field": "reason", "op": "is", "values": ["BHV_AUTH_SEEN"]}]);
        let found = ask(&history, json!({"last": 86400, "filters": filters}));
        assert_eq!(found.total, 1);
        assert_eq!(ask(&history, json!({"last": 86400})).total, 2);
        let rows = ask(&history, json!({"last": 86400, "rows": 10}));
        assert_eq!(rows.rows.len(), 2);
        assert_eq!(rows.rows[0]["behavior"]["mode"], "shadow");
        assert_eq!(rows.rows[0]["behavior"]["stage"]["reason"], "BHV_AUTH_SEEN");
        assert_eq!(
            rows.rows[0]["behavior"]["signals"][0]["id"],
            "auth-failure-burst"
        );
    }

    #[test]
    fn a_trace_id_finds_its_request_and_no_other() {
        let (_dir, history) = history();
        let mut first = event(NOW - 10, "/a", "block");
        first["trace"] = json!("a3f09c1b7e24d5c8");
        let mut second = event(NOW - 20, "/b", "allow");
        second["trace"] = json!("a000000000000000");
        // As a proxy wrote it before requests had IDs.
        let old = event(NOW - 30, "/old", "allow");
        history.add(&[first, second, old], NOW);
        let find = |ids: Value| {
            let filters = json!([{"field": "trace", "op": "is", "values": ids}]);
            ask(
                &history,
                json!({"last": 3600, "filters": filters, "rows": 10}),
            )
        };
        let found = find(json!(["a3f09c1b7e24d5c8"]));
        assert_eq!((found.total, found.rows.len()), (1, 1));
        assert_eq!(found.rows[0]["path"], "/a");
        assert_eq!(found.rows[0]["trace"], "a3f09c1b7e24d5c8");
        assert_eq!(
            find(json!(["a3f09c1b7e24d5c8", "a000000000000000"])).total,
            2
        );
        assert_eq!(find(json!(["affffffffffffff0"])).total, 0);
        // IDs are not counted as the most frequent values of a field.
        assert_eq!(ask(&history, json!({"last": 3600})).total, 3);
        assert!(
            !ask(&history, json!({"last": 3600}))
                .top
                .contains_key("trace")
        );
    }

    #[test]
    fn mistakes_in_a_question_are_named() {
        let (_dir, history) = history();
        let filter = |field: &str, op: &str, value: &str| json!({"last": 60, "filters": [{"field": field, "op": op, "values": [value]}]});
        for query in [
            json!({}),
            json!({"last": 60, "from": 1}),
            json!({"last": 0}),
            json!({"from": NOW, "to": NOW - 5}),
            json!({"last": 60, "group": "weight"}),
            json!({"last": 60, "filters": [{"field": "path", "op": "is", "values": []}]}),
            filter("body", "is", "x"),
            filter("client", "is", "192.0.2.0/33"),
            filter("status", "at_least", "x"),
            filter("status", "at_least", "inf"),
            json!({"last": 60, "group": "trace"}),
            filter("trace", "is", ""),
            filter("trace", "is", "a3f09c1b7e24d5c"),
            filter("trace", "is", "a3f09c1b7e24d5c80"),
            filter("trace", "is", "A3F09C1B7E24D5C8"),
            filter("trace", "is", "a3f09c1b7e24d5cg"),
            filter("trace", "is", "a3f09c1b7e24d5c8' OR 1=1 --"),
            filter("trace", "is_not", "a3f09c1b7e24d5c8"),
            filter("trace", "contains", "a3f09c1b7e24d5c8"),
            filter("trace", "starts_with", "a3f0"),
        ] {
            let asked = serde_json::from_value(query.clone()).unwrap();
            assert!(history.search(&asked, NOW).is_err(), "{query}");
        }
    }

    #[test]
    fn steps_groups_and_rows_cover_the_period() {
        let (_dir, history) = history();
        let all: Vec<_> = (0..300)
            .map(|n| event(NOW - n * 10, &format!("/{}", n % 60), "allow"))
            .collect();
        history.add(&all, NOW);
        let view = ask(&history, json!({"last": 3600, "group": "path", "rows": 5}));
        assert_eq!((view.step, view.total, view.stored), (30, 300, 300));
        assert_eq!(view.groups.len(), TOP + 1);
        assert_eq!(view.groups.iter().map(|s| s.total).sum::<u64>(), 300);
        let rest = view.groups.last().unwrap();
        assert_eq!((&rest.name, rest.total), (&None, 50));
        let length = ((view.last - view.first) / view.step + 1) as usize;
        assert_eq!(view.decisions[0].values.len(), length);
        assert!(length as u64 <= MAX_STEPS + 1);
        let times: Vec<_> = view
            .rows
            .iter()
            .map(|r| r["timestamp"].as_u64().unwrap())
            .collect();
        assert_eq!(times, [NOW, NOW - 10, NOW - 20, NOW - 30, NOW - 40]);
        assert_eq!(view.top["path"].len(), TOP);
        assert_eq!(view.top["header:x-app"], [("One".to_owned(), 300)]);
        assert_eq!(view.inspection_ms, Some(0.1));
        let range = ask(&history, json!({"from": NOW - 100, "to": NOW - 50}));
        assert_eq!((range.step, range.total), (5, 5));
        for days in [1u64, 7, 31, 366] {
            let seconds = days * 86_400;
            assert!(seconds.div_ceil(step(seconds)) <= MAX_STEPS);
        }
    }

    #[test]
    fn a_busy_hour_is_thinned_out_and_its_sums_stay() {
        let (dir, history) = history();
        let start = NOW - NOW % HOUR;
        let now = start + HOUR - 1;
        for part in 0..5 {
            let all: Vec<_> = (0..4000)
                .map(|n| {
                    event(
                        start + n % 3600,
                        &format!("/{part}"),
                        if n % 1000 == 0 { "block" } else { "allow" },
                    )
                })
                .collect();
            history.add(&all, now);
        }
        let query = serde_json::from_value(json!({"last": 3600})).unwrap();
        let view = history.search(&query, now).unwrap().unwrap();
        assert_eq!(view.total, 20_000);
        assert!(view.stored < 14_000, "{}", view.stored);
        let blocked = view
            .decisions
            .iter()
            .find(|s| s.name.as_deref() == Some("block"));
        assert_eq!(blocked.unwrap().total, 20);
        // A day later less detail is left, after a restart too.
        let later = now + 2 * 86_400;
        let history = History::open(dir.path(), 31).unwrap();
        assert!(history.has("a", start + 3598, 7) && !history.has("a", start + 3600, 7));
        assert!(!history.has("b", start, 7));
        history.add(&[event(later, "/new", "allow")], later);
        let query = serde_json::from_value(json!({"last": 3 * 86_400})).unwrap();
        let view = history.search(&query, later).unwrap().unwrap();
        assert_eq!(view.total, 20_001);
        assert!(view.stored <= OLD as u64 + 30, "{}", view.stored);
        // And at the end nothing is left.
        let end = later + 40 * 86_400;
        history.add(&[event(end, "/new", "allow")], end);
        assert_eq!(history.hours().unwrap(), [end - end % HOUR]);
    }

    #[test]
    fn heavy_lines_keep_their_share() {
        let mut all = vec![event(1, "/heavy", "allow")];
        all[0]["weight"] = json!(900.0);
        all.extend((2..102).map(|n| event(n, "/light", "allow")));
        let kept = thin(all.iter().map(Value::to_string).collect(), 10);
        let sum = |path: &str| -> f64 {
            let seen = kept.iter().filter_map(|l| parse(l));
            seen.filter(|s| s.path.as_deref() == Some(path))
                .map(|s| s.weight())
                .sum()
        };
        assert!((sum("/heavy") + sum("/light") - 1000.0).abs() < 0.001);
        assert!((sum("/heavy") - 900.0).abs() <= 100.0);
    }

    #[test]
    fn damaged_lines_and_wrong_clocks_are_left_out() {
        let (dir, history) = history();
        history.add(
            &[
                event(NOW + 90_000, "/future", "allow"),
                event(5, "/old", "allow"),
                event(NOW - 1, "/a", "allow"),
            ],
            NOW,
        );
        let hour = NOW - 1 - (NOW - 1) % HOUR;
        let path = dir.path().join(format!("history/{hour}.jsonl"));
        let mut file = OpenOptions::new().append(true).open(path).unwrap();
        file.write_all(b"{\"timestamp\": 1\n\xff\xfe").unwrap();
        assert_eq!(ask(&history, json!({"last": 3600})).total, 1);
        // What follows a line that is no text, or that was cut off, counts.
        drop(file);
        history.add(&[event(NOW - 1, "/b", "allow")], NOW);
        assert_eq!(ask(&history, json!({"last": 3600})).total, 2);
    }

    #[test]
    fn a_restart_neither_repeats_nor_loses_requests() {
        let (dir, history) = history();
        let other = |time: u64, number: u64| {
            let mut event = event(time, "/", "allow");
            event["replica"] = json!("b");
            event["request_id"] = json!(number);
            event
        };
        history.add(&[other(NOW - 9, 1), other(NOW - 9, 2)], NOW);
        history.add(&[event(NOW - 2, "/", "allow")], NOW);
        let history = History::open(dir.path(), 31).unwrap();
        // The newest request of another proxy says nothing about this one.
        assert!(history.has("b", NOW - 9, 2) && history.has("b", NOW - 10, 3));
        assert!(!history.has("b", NOW - 9, 3) && !history.has("b", NOW - 5, 1));
    }

    #[test]
    fn old_requests_go_without_new_ones() {
        let dir = tempfile::tempdir().unwrap();
        let history = History::open(dir.path(), 1).unwrap();
        history.add(&[event(NOW, "/", "allow")], NOW);
        let history = History::open(dir.path(), 1).unwrap();
        history.add(&[], NOW + 3 * 86_400);
        assert!(history.hours().unwrap().is_empty());
        let mode = fs::metadata(dir.path().join("history"))
            .unwrap()
            .permissions();
        assert_eq!(mode.mode() & 0o777, 0o700);
    }
}
