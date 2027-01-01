//! The live attack map: where requests come from and what was done about
//! them, counted per country for the last seconds, minutes or day.
//!
//! The newest requests are kept in a ring in memory, so that a question about
//! the last minutes does not read a file. A question about a longer period, or
//! one that the ring has lost the start of, is answered from the files of the
//! history. No client address, path, header or query is kept here or put into
//! an answer: only a country code of two letters, the decision, and the names
//! of the reason, the route, the domain and the address lists that hold the
//! client.

use crate::{
    Result,
    config::ProxyPlace,
    history::{History, Query},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::{HashMap, VecDeque},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

/// Most requests that the ring holds. The oldest goes first.
const RING: usize = 50_000;
/// Different names of reasons, routes and domains that the ring keeps apart.
const NAMES: usize = 2_048;
const MIN_WINDOW: u64 = 5;
/// A day, the longest period that the history keeps for a question.
const MAX_WINDOW: u64 = 86_400;
/// The course lines show the last five minutes in steps of five seconds.
const STEP: u64 = 5;
const STEPS: usize = 60;
/// Newest requests that a rule acted on, in an answer.
const MAX_LATEST: usize = 50;
/// Different countries in an answer. The rest is summed in `others`.
const MAX_COUNTRIES: usize = 300;
/// Different reasons that a country or the whole answer lists.
const MAX_REASONS: usize = 12;
const MAX_COUNTRY_REASONS: usize = 6;
/// Longest name of a reason or a route, and of a domain, in characters.
const MAX_NAME: usize = 64;
const MAX_DOMAIN: usize = 253;
/// Address lists that an answer counts apart, and that one request names.
const MAX_LISTS: usize = 16;
const MAX_REQUEST_LISTS: usize = 8;
/// Without a cursor, the arcs show the last seconds.
const FRESH_SECONDS: u64 = 3;
/// Answers from the files that are kept for a moment, and for how long.
const KEPT: usize = 8;
/// A request stands for at most this many, so that a sum cannot overflow.
const MAX_WEIGHT: f64 = 1_000_000.0;

/// What a rule did with a request.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Decision {
    Allow,
    Block,
    Respond,
    Divert,
    /// Let through, and a rule in shadow mode would have acted.
    Shadow,
    Other,
}

impl Decision {
    fn of(text: &str) -> Self {
        match text {
            "allow" => Self::Allow,
            "block" => Self::Block,
            "respond" => Self::Respond,
            "divert" => Self::Divert,
            "shadow" => Self::Shadow,
            _ => Self::Other,
        }
    }
    fn name(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Block => "block",
            Self::Respond => "respond",
            Self::Divert => "divert",
            Self::Shadow => "shadow",
            Self::Other => "other",
        }
    }
    /// A rule refused, answered or diverted the request.
    fn stopped(self) -> bool {
        !matches!(self, Self::Allow | Self::Shadow)
    }
}

/// One request as the ring keeps it.
struct Entry {
    seq: u64,
    time: u64,
    weight: f32,
    country: Option<[u8; 2]>,
    decision: Decision,
    reason: Arc<str>,
    route: Arc<str>,
    host: Arc<str>,
    /// The name of the proxy that saw the request, without its address.
    proxy: Arc<str>,
    /// The address lists that hold the client, as names with a comma
    /// between them. Empty for a client on no list.
    lists: Arc<str>,
}

#[derive(Default)]
struct Ring {
    entries: VecDeque<Entry>,
    /// The number that the next request gets.
    next: u64,
    /// The newest time of a request that the ring had to forget.
    lost_to: u64,
    names: HashMap<Box<str>, Arc<str>>,
}

impl Ring {
    /// One shared copy of a name, and a fixed one when too many differ.
    fn name(&mut self, text: &str, most: usize) -> Arc<str> {
        let text: String = text
            .chars()
            .filter(|c| !c.is_control())
            .take(most)
            .collect();
        if let Some(found) = self.names.get(text.as_str()) {
            return found.clone();
        }
        if self.names.len() >= NAMES {
            return "(other)".into();
        }
        let shared: Arc<str> = text.as_str().into();
        self.names.insert(text.into(), shared.clone());
        shared
    }

    /// The valid names of the lists of an event, joined. When too many
    /// names differ, a request counts as on no list: a made-up name would
    /// be a list that no proxy has.
    fn lists(&mut self, value: &Value) -> Arc<str> {
        let joined = join_lists(
            value
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str),
        );
        if let Some(found) = self.names.get(joined.as_str()) {
            return found.clone();
        }
        if self.names.len() >= NAMES {
            return self.name("", MAX_NAME);
        }
        let shared: Arc<str> = joined.as_str().into();
        self.names.insert(joined.into(), shared.clone());
        shared
    }
}

/// A name of an address list, as the process file of a proxy allows it.
fn list_name(text: &str) -> bool {
    let word =
        |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-');
    !text.is_empty() && text.len() <= MAX_NAME && text.bytes().all(word)
}

/// The valid names, each once, with a comma between them.
fn join_lists<'a>(names: impl Iterator<Item = &'a str>) -> String {
    let mut found: Vec<&str> = Vec::new();
    for name in names {
        if found.len() >= MAX_REQUEST_LISTS {
            break;
        }
        if list_name(name) && !found.contains(&name) {
            found.push(name);
        }
    }
    found.join(",")
}

/// The requests of the last minutes, in memory.
pub struct Live {
    ring: Mutex<Ring>,
    /// When the ring started to fill: older requests are in the files only.
    started: u64,
    kept: Mutex<Vec<(String, Instant, Arc<Sums>)>>,
}

impl Live {
    pub fn new(now: u64) -> Self {
        Self {
            ring: Mutex::new(Ring::default()),
            started: now,
            kept: Mutex::new(Vec::new()),
        }
    }

    /// Takes what the proxies sent. The fields that the map does not need
    /// are not read.
    pub fn note(&self, events: &[Value]) {
        let Ok(mut ring) = self.ring.lock() else {
            return;
        };
        for event in events {
            let Some(time) = event["timestamp"].as_u64() else {
                continue;
            };
            let weight = event["weight"]
                .as_f64()
                .filter(|w| w.is_finite() && *w >= 0.0)
                .map_or(1.0, |w| w.min(MAX_WEIGHT));
            let decision = Decision::of(event["decision"].as_str().unwrap_or(""));
            let first = |key: &str| event[key][0].as_str();
            let decision = if decision == Decision::Allow && first("shadow_reasons").is_some() {
                Decision::Shadow
            } else {
                decision
            };
            let reason = first("reasons")
                .or(first("shadow_reasons"))
                .unwrap_or("NONE");
            let entry = Entry {
                seq: ring.next,
                time,
                weight: weight as f32,
                country: country_of(event["country"].as_str()),
                decision,
                reason: ring.name(reason, MAX_NAME),
                route: ring.name(event["route"].as_str().unwrap_or(""), MAX_NAME),
                host: ring.name(event["host"].as_str().unwrap_or(""), MAX_DOMAIN),
                proxy: ring.name(
                    event["replica"]
                        .as_str()
                        .unwrap_or("")
                        .split(' ')
                        .next()
                        .unwrap_or(""),
                    MAX_NAME,
                ),
                lists: ring.lists(&event["lists"]),
            };
            ring.next += 1;
            ring.entries.push_back(entry);
            if ring.entries.len() > RING
                && let Some(old) = ring.entries.pop_front()
            {
                ring.lost_to = ring.lost_to.max(old.time);
            }
        }
    }
}

/// A country code is two letters. Anything else is not a country.
fn country_of(text: Option<&str>) -> Option<[u8; 2]> {
    let bytes = text?.as_bytes();
    (bytes.len() == 2 && bytes.iter().all(u8::is_ascii_alphabetic))
        .then(|| [bytes[0].to_ascii_uppercase(), bytes[1].to_ascii_uppercase()])
}

fn code(country: [u8; 2]) -> String {
    country.iter().map(|b| char::from(*b)).collect()
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Ask {
    /// How many seconds back the totals reach.
    window: Option<u64>,
    /// `allow`, `block`, `respond`, `divert`, `shadow` or `stopped`.
    decision: Option<String>,
    domain: Option<String>,
    route: Option<String>,
    reason: Option<String>,
    /// Only requests from an address on this address list.
    list: Option<String>,
    /// The cursor of the answer before, to count only what came since.
    after: Option<u64>,
}

#[derive(Clone, Copy, PartialEq)]
enum Wanted {
    Any,
    One(Decision),
    Stopped,
    Shadow,
}

struct Filter {
    decision: Wanted,
    domain: Option<String>,
    route: Option<String>,
    reason: Option<String>,
    list: Option<String>,
}

impl Filter {
    fn key(&self, window: u64) -> String {
        let decision = match self.decision {
            Wanted::Any => "any",
            Wanted::One(one) => one.name(),
            Wanted::Stopped => "stopped",
            Wanted::Shadow => "shadow",
        };
        format!(
            "{window}\n{decision}\n{}\n{}\n{}\n{}",
            self.domain.as_deref().unwrap_or(""),
            self.route.as_deref().unwrap_or(""),
            self.reason.as_deref().unwrap_or(""),
            self.list.as_deref().unwrap_or("")
        )
    }
    fn fits(&self, request: &Rec<'_>) -> bool {
        let decision = match self.decision {
            Wanted::Any => true,
            Wanted::One(one) => request.decision == one,
            Wanted::Stopped => request.decision.stopped(),
            Wanted::Shadow => request.decision == Decision::Shadow,
        };
        decision
            && self.domain.as_deref().is_none_or(|v| v == request.host)
            && self.route.as_deref().is_none_or(|v| v == request.route)
            && self.reason.as_deref().is_none_or(|v| v == request.reason)
            && self
                .list
                .as_deref()
                .is_none_or(|v| request.lists.split(',').any(|name| name == v))
    }
}

/// A name of a filter: 1 to `most` characters and no control character.
fn named(
    value: &Option<String>,
    most: usize,
    what: &str,
) -> std::result::Result<Option<String>, String> {
    let Some(text) = value else { return Ok(None) };
    if text.is_empty() || text.chars().count() > most || text.chars().any(char::is_control) {
        return Err(format!(
            "The {what} filter has 1 to {most} characters and no control character."
        ));
    }
    Ok(Some(text.clone()))
}

impl Ask {
    fn checked(&self) -> std::result::Result<(u64, Filter), String> {
        let window = self.window.unwrap_or(60);
        if !(MIN_WINDOW..=MAX_WINDOW).contains(&window) {
            return Err(format!(
                "The window is {MIN_WINDOW} to {MAX_WINDOW} seconds."
            ));
        }
        let decision = match self.decision.as_deref() {
            None | Some("") => Wanted::Any,
            Some("stopped") => Wanted::Stopped,
            Some("shadow") => Wanted::Shadow,
            Some(text @ ("allow" | "block" | "respond" | "divert")) => {
                Wanted::One(Decision::of(text))
            }
            Some(_) => {
                return Err(
                    "The decision is allow, block, respond, divert, shadow or stopped.".into(),
                );
            }
        };
        let filter = Filter {
            decision,
            domain: named(&self.domain, MAX_DOMAIN, "domain")?,
            route: named(&self.route, MAX_NAME, "route")?,
            reason: named(&self.reason, MAX_NAME, "reason")?,
            list: match named(&self.list, MAX_NAME, "list")? {
                Some(name) if !list_name(&name) => {
                    return Err("The list filter is a name of a-z, 0-9, `.`, `_` and `-`.".into());
                }
                other => other,
            },
        };
        Ok((window, filter))
    }
}

/// A country, or none, and the name of a reason.
type Source = (Option<[u8; 2]>, Arc<str>);

/// One request as the sums read it, from the ring or from a file.
struct Rec<'a> {
    time: u64,
    weight: f64,
    country: Option<[u8; 2]>,
    decision: Decision,
    reason: &'a str,
    route: &'a str,
    host: &'a str,
    /// Names of address lists with a comma between them, or empty.
    lists: &'a str,
}

#[derive(Clone, Default)]
struct Counts {
    requests: f64,
    allow: f64,
    block: f64,
    respond: f64,
    divert: f64,
    other: f64,
    shadow: f64,
}

impl Counts {
    fn add(&mut self, request: &Rec<'_>) {
        let weight = request.weight;
        self.requests += weight;
        match request.decision {
            Decision::Allow => self.allow += weight,
            Decision::Block => self.block += weight,
            Decision::Respond => self.respond += weight,
            Decision::Divert => self.divert += weight,
            Decision::Shadow => self.shadow += weight,
            Decision::Other => self.other += weight,
        }
    }
    fn stopped(&self) -> f64 {
        self.block + self.respond + self.divert + self.other
    }
    fn json(&self) -> Value {
        json!({
            "requests": whole(self.requests),
            "stopped": whole(self.stopped()),
            "allow": whole(self.allow),
            "block": whole(self.block),
            "respond": whole(self.respond),
            "divert": whole(self.divert),
            "shadow": whole(self.shadow),
        })
    }
}

fn whole(value: f64) -> u64 {
    if value.is_finite() && value > 0.0 {
        value.round() as u64
    } else {
        0
    }
}

#[derive(Default)]
struct Country {
    counts: Counts,
    /// Requests from an address on an address list.
    listed: f64,
    reasons: Vec<(String, f64, Decision)>,
}

/// What a pass over the requests found.
struct Sums {
    total: Counts,
    countries: HashMap<[u8; 2], Country>,
    unknown: Counts,
    others: Counts,
    /// Requests from an address on any address list, and for each list.
    listed: Counts,
    lists: Vec<(String, Counts)>,
    reasons: Vec<(String, f64, Decision)>,
    requests: [f64; STEPS],
    stopped: [f64; STEPS],
    first: u64,
    last_requests: f64,
    last_stopped: f64,
    /// Whether any request in the pass had a country.
    lookup: bool,
    /// The newest requests that a rule acted on, newest first.
    latest: Vec<(u64, u64, Value)>,
    /// How many requests the files held, and how many of them were stored.
    stored: u64,
}

/// A reason is counted with the decision of its first request: a rule has one
/// action, so the colour of a reason is the colour of that action.
fn push_reason(
    list: &mut Vec<(String, f64, Decision)>,
    most: usize,
    name: &str,
    weight: f64,
    decision: Decision,
) {
    if let Some(found) = list.iter_mut().find(|(n, _, _)| n == name) {
        found.1 += weight;
    } else if list.len() < most {
        list.push((name.to_owned(), weight, decision));
    } else if let Some(last) = list.last_mut() {
        // The table is full: the last entry stands for the rest.
        last.1 += weight;
    }
}

impl Sums {
    fn new(now: u64) -> Self {
        Self {
            total: Counts::default(),
            countries: HashMap::new(),
            unknown: Counts::default(),
            others: Counts::default(),
            listed: Counts::default(),
            lists: Vec::new(),
            reasons: Vec::new(),
            requests: [0.0; STEPS],
            stopped: [0.0; STEPS],
            first: (now / STEP).saturating_sub(STEPS as u64 - 1) * STEP,
            last_requests: 0.0,
            last_stopped: 0.0,
            lookup: false,
            latest: Vec::new(),
            stored: 0,
        }
    }

    /// Counts one request. `from` is the start of the window and `now` the
    /// end of the course. `order` ranks the newest among equal times.
    fn count(&mut self, request: &Rec<'_>, filter: &Filter, from: u64, now: u64, order: u64) {
        // Only the window counts: the course reaches further back.
        if request.country.is_some() && request.time >= from {
            self.lookup = true;
        }
        if !filter.fits(request) {
            return;
        }
        let weight = request.weight;
        let stopped = request.decision.stopped();
        if request.time >= self.first {
            let at = ((request.time - self.first) / STEP) as usize;
            if let Some(slot) = self.requests.get_mut(at) {
                *slot += weight;
                if stopped {
                    self.stopped[at] += weight;
                }
            }
        }
        if request.time + 10 > now {
            self.last_requests += weight;
            if stopped {
                self.last_stopped += weight;
            }
        }
        if request.time < from {
            return;
        }
        self.total.add(request);
        let listed = !request.lists.is_empty();
        if listed {
            self.listed.add(request);
            for name in request.lists.split(',') {
                if let Some(found) = self.lists.iter_mut().find(|(known, _)| known == name) {
                    found.1.add(request);
                } else if self.lists.len() < MAX_LISTS {
                    let mut counts = Counts::default();
                    counts.add(request);
                    self.lists.push((name.to_owned(), counts));
                }
            }
        }
        let acted = stopped || request.decision == Decision::Shadow;
        if acted {
            push_reason(
                &mut self.reasons,
                MAX_REASONS,
                request.reason,
                weight,
                request.decision,
            );
            self.latest.push((
                request.time,
                order,
                json!({
                    "time": request.time,
                    "country": request.country.map(code),
                    "decision": request.decision.name(),
                    "reason": request.reason,
                    "route": request.route,
                    "domain": request.host,
                    "lists": request.lists.split(',').filter(|name| !name.is_empty()).collect::<Vec<_>>(),
                }),
            ));
            if self.latest.len() > MAX_LATEST * 4 {
                self.trim();
            }
        }
        let Some(country) = request.country else {
            self.unknown.add(request);
            return;
        };
        if !self.countries.contains_key(&country) && self.countries.len() >= MAX_COUNTRIES {
            self.others.add(request);
            return;
        }
        let one = self.countries.entry(country).or_default();
        one.counts.add(request);
        if listed {
            one.listed += weight;
        }
        if acted {
            push_reason(
                &mut one.reasons,
                MAX_COUNTRY_REASONS,
                request.reason,
                weight,
                request.decision,
            );
        }
    }

    fn trim(&mut self) {
        self.latest
            .sort_by_key(|(time, order, _)| std::cmp::Reverse((*time, *order)));
        self.latest.truncate(MAX_LATEST);
    }
}

fn top(list: &[(String, f64, Decision)]) -> Option<&str> {
    list.iter()
        .max_by(|a, b| a.1.total_cmp(&b.1).then_with(|| b.0.cmp(&a.0)))
        .map(|(name, _, _)| name.as_str())
}

impl Live {
    /// Answers a question. The outer error is a mistake in the question.
    pub fn answer(
        &self,
        history: &History,
        places: &[ProxyPlace],
        ask: &Ask,
        now: u64,
    ) -> std::result::Result<Result<Value>, String> {
        let (window, filter) = ask.checked()?;
        let from = now.saturating_sub(window);
        let mut sums = Sums::new(now);
        let reach = from.min(sums.first);
        let from_memory = self.count_memory(reach, &filter, from, now, &mut sums);
        let (source, sums, sampled) = if from_memory {
            ("memory", Arc::new(sums), false)
        } else {
            match self.count_files(history, &filter, window, now) {
                Ok(found) => ("files", found.0, found.1),
                Err(mistake) => return Ok(Err(mistake)),
            }
        };
        let (fresh, cursor) = self.fresh(&filter, ask.after, now);
        Ok(Ok(view(
            &sums, places, window, now, source, sampled, fresh, cursor,
        )))
    }

    /// Counts from the ring when it holds every request since `reach`.
    fn count_memory(
        &self,
        reach: u64,
        filter: &Filter,
        from: u64,
        now: u64,
        sums: &mut Sums,
    ) -> bool {
        let Ok(ring) = self.ring.lock() else {
            return false;
        };
        if reach < self.started.max(ring.lost_to + 1) {
            return false;
        }
        for entry in ring
            .entries
            .iter()
            .filter(|e| e.time >= reach && e.time <= now)
        {
            let request = rec(entry);
            sums.count(&request, filter, from, now, entry.seq);
        }
        sums.trim();
        true
    }

    /// Counts from the files of the history, and keeps the sums for a moment
    /// so that several pages do not read the same files.
    fn count_files(
        &self,
        history: &History,
        filter: &Filter,
        window: u64,
        now: u64,
    ) -> Result<(Arc<Sums>, bool)> {
        let key = filter.key(window);
        let keep = Duration::from_secs(if window > 3600 { 10 } else { 3 });
        if let Ok(kept) = self.kept.lock()
            && let Some((_, _, sums)) = kept
                .iter()
                .find(|(k, at, _)| *k == key && at.elapsed() < keep)
        {
            return Ok((
                sums.clone(),
                sums.stored > 0 && sums.total.requests.round() as u64 > sums.stored,
            ));
        }
        let reach = window.max(STEP * STEPS as u64);
        let query = Query::for_map(Some(reach), None, None, Vec::new());
        let plan = history.plan(&query, now)?;
        let mut sums = Sums::new(now);
        let from = now.saturating_sub(window);
        let mut order = 0;
        let (total, stored) = history.walk(&plan, |hit| {
            order += 1;
            let lists = join_lists(hit.lists.iter().map(String::as_str));
            let request = Rec {
                time: hit.time,
                weight: hit.weight.min(MAX_WEIGHT),
                country: country_of(hit.country),
                decision: if hit.shadow {
                    Decision::Shadow
                } else {
                    Decision::of(hit.decision)
                },
                reason: hit.reason,
                route: hit.route.unwrap_or(""),
                host: hit.host.unwrap_or(""),
                lists: &lists,
            };
            sums.count(&request, filter, from, now, order);
        })?;
        sums.trim();
        sums.stored = stored;
        let sampled = total > stored;
        let sums = Arc::new(sums);
        if let Ok(mut kept) = self.kept.lock() {
            kept.retain(|(k, at, _)| *k != key && at.elapsed() < Duration::from_secs(10));
            if kept.len() >= KEPT {
                kept.remove(0);
            }
            kept.push((key, Instant::now(), sums.clone()));
        }
        Ok((sums, sampled))
    }

    /// The requests that came since the cursor, per country and decision.
    /// They are always read from the ring, which holds the newest ones.
    fn fresh(&self, filter: &Filter, after: Option<u64>, now: u64) -> (Vec<Value>, u64) {
        let Ok(ring) = self.ring.lock() else {
            return (Vec::new(), 0);
        };
        let first = ring.entries.front().map_or(ring.next, |e| e.seq);
        let wanted = |entry: &Entry| match after {
            Some(after) if after <= ring.next => entry.seq >= after,
            _ => entry.time + FRESH_SECONDS >= now,
        };
        // What a source sent, and how much of it was in an address list.
        let mut found: HashMap<Source, (Counts, f64)> = HashMap::new();
        let skip = after.filter(|a| *a <= ring.next).map_or(0, |a| {
            a.saturating_sub(first).min(ring.entries.len() as u64)
        }) as usize;
        for entry in ring.entries.iter().skip(skip).filter(|e| wanted(e)) {
            let request = rec(entry);
            if !filter.fits(&request) {
                continue;
            }
            let key = (entry.country, entry.proxy.clone());
            if found.len() >= MAX_COUNTRIES * 2 && !found.contains_key(&key) {
                continue;
            }
            let one = found.entry(key).or_default();
            one.0.add(&request);
            if !request.lists.is_empty() {
                one.1 += request.weight;
            }
        }
        let mut list: Vec<(Source, (Counts, f64))> = found.into_iter().collect();
        list.sort_by(|a, b| {
            b.1.0
                .requests
                .total_cmp(&a.1.0.requests)
                .then_with(|| a.0.cmp(&b.0))
        });
        let list = list
            .into_iter()
            .map(|((country, proxy), (counts, listed))| {
                let mut item = counts.json();
                item["listed"] = json!(whole(listed));
                item["code"] = json!(country.map(code));
                item["proxy"] = json!(&*proxy);
                item
            })
            .collect();
        (list, ring.next)
    }
}

fn rec(entry: &Entry) -> Rec<'_> {
    Rec {
        time: entry.time,
        weight: f64::from(entry.weight),
        country: entry.country,
        decision: entry.decision,
        reason: &entry.reason,
        route: &entry.route,
        host: &entry.host,
        lists: &entry.lists,
    }
}

#[allow(clippy::too_many_arguments)]
fn view(
    sums: &Sums,
    places: &[ProxyPlace],
    window: u64,
    now: u64,
    source: &str,
    sampled: bool,
    fresh: Vec<Value>,
    cursor: u64,
) -> Value {
    let mut ranked: Vec<(&[u8; 2], &Country)> = sums.countries.iter().collect();
    ranked.sort_by(|a, b| {
        b.1.counts
            .requests
            .total_cmp(&a.1.counts.requests)
            .then_with(|| a.0.cmp(b.0))
    });
    let countries: Vec<Value> = ranked
        .into_iter()
        .map(|(country, one)| {
            let mut item = one.counts.json();
            item["code"] = json!(code(*country));
            item["listed"] = json!(whole(one.listed));
            item["reason"] = json!(top(&one.reasons));
            let mut list: Vec<&(String, f64, Decision)> = one.reasons.iter().collect();
            list.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            item["reasons"] = json!(
                list.into_iter()
                    .map(|(name, count, decision)| {
                        json!({"reason": name, "requests": whole(*count), "decision": decision.name()})
                    })
                    .collect::<Vec<_>>()
            );
            item
        })
        .collect();
    let mut reasons: Vec<&(String, f64, Decision)> = sums.reasons.iter().collect();
    reasons.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let reasons: Vec<Value> = reasons
        .into_iter()
        .map(|(name, count, decision)| {
                        json!({"reason": name, "requests": whole(*count), "decision": decision.name()})
                    })
        .collect();
    let mut lists: Vec<&(String, Counts)> = sums.lists.iter().collect();
    lists.sort_by(|a, b| {
        b.1.requests
            .total_cmp(&a.1.requests)
            .then_with(|| a.0.cmp(&b.0))
    });
    let lists: Vec<Value> = lists
        .into_iter()
        .map(|(name, counts)| {
            let mut item = counts.json();
            item["name"] = json!(name);
            item
        })
        .collect();
    let latest: Vec<&Value> = sums.latest.iter().map(|(_, _, item)| item).collect();
    let places: Vec<Value> = places
        .iter()
        .map(|p| json!({"name": p.name, "label": p.label, "latitude": p.latitude, "longitude": p.longitude}))
        .collect();
    json!({
        "time": now,
        "window": window,
        "source": source,
        "sampled": sampled,
        "cursor": cursor,
        "lookup": sums.lookup,
        "totals": sums.total.json(),
        "unknown": sums.unknown.json(),
        "others": sums.others.json(),
        "listed": sums.listed.json(),
        "lists": lists,
        "countries": countries,
        "reasons": reasons,
        "latest": latest,
        "fresh": fresh,
        "rate": {
            "requests": sums.last_requests / 10.0,
            "stopped": sums.last_stopped / 10.0,
        },
        "course": {
            "first": sums.first,
            "step": STEP,
            "requests": sums.requests.iter().map(|v| whole(*v)).collect::<Vec<_>>(),
            "stopped": sums.stopped.iter().map(|v| whole(*v)).collect::<Vec<_>>(),
        },
        "places": places,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_800_000_000;

    fn event(back: u64, country: Option<&str>, decision: &str, reason: &str) -> Value {
        let reasons = if decision == "allow" {
            json!([])
        } else {
            json!([reason])
        };
        json!({"timestamp": NOW - back, "weight": 1.0, "country": country,
            "decision": decision, "reasons": reasons,
            "shadow_reasons": if decision == "shadow" { json!([reason]) } else { json!([]) },
            "route": "login", "host": "shop.example.com",
            "client": "192.0.2.77", "peer": "198.51.100.9", "path": "/secret/account?id=5",
            "user_agent": "agent-with-secret", "headers": {"authorization": "Bearer hunter2"}})
    }

    fn history() -> (tempfile::TempDir, History) {
        let dir = tempfile::tempdir().unwrap();
        let history = History::open(dir.path(), 31).unwrap();
        (dir, history)
    }

    fn ask(live: &Live, history: &History, body: Value) -> std::result::Result<Value, String> {
        let ask: Ask = serde_json::from_value(body).map_err(|e| e.to_string())?;
        live.answer(history, &[], &ask, NOW).map(|r| r.unwrap())
    }

    #[test]
    fn counts_per_country_with_the_top_reason() {
        let (_dir, history) = history();
        let live = Live::new(NOW - 10_000);
        live.note(&[
            event(3, Some("ID"), "block", "SQLI"),
            event(4, Some("ID"), "block", "SQLI"),
            event(5, Some("ID"), "block", "XSS"),
            event(6, Some("ID"), "allow", "NONE"),
            event(7, Some("us"), "allow", "NONE"),
            event(8, None, "block", "SQLI"),
        ]);
        let answer = ask(&live, &history, json!({"window": 60})).unwrap();
        assert_eq!(answer["source"], "memory");
        assert_eq!(answer["totals"]["requests"], 6);
        assert_eq!(answer["totals"]["stopped"], 4);
        assert_eq!(answer["unknown"]["requests"], 1);
        let first = &answer["countries"][0];
        assert_eq!(first["code"], "ID");
        assert_eq!(first["requests"], 4);
        assert_eq!(first["block"], 3);
        assert_eq!(first["reason"], "SQLI");
        assert_eq!(answer["countries"][1]["code"], "US");
        assert_eq!(answer["latest"].as_array().unwrap().len(), 4);
        assert_eq!(answer["latest"][0]["reason"], "SQLI");
        assert_eq!(answer["lookup"], true);
        // A reason carries the decision of its rule, so the page can colour it.
        assert_eq!(answer["reasons"][0]["reason"], "SQLI");
        assert_eq!(answer["reasons"][0]["decision"], "block");
        assert_eq!(
            answer["course"]["requests"].as_array().unwrap().len(),
            STEPS
        );
    }

    #[test]
    fn a_reason_carries_the_decision_of_its_rule_in_the_whole_answer_and_in_a_country() {
        let (_dir, history) = history();
        let live = Live::new(NOW - 10_000);
        live.note(&[
            event(3, Some("ID"), "respond", "SLOW"),
            event(4, Some("ID"), "divert", "TRAP"),
            event(5, Some("ID"), "shadow", "WATCH"),
        ]);
        let answer = ask(&live, &history, json!({"window": 60})).unwrap();
        let decision = |list: &Value, reason: &str| {
            list.as_array()
                .unwrap()
                .iter()
                .find(|r| r["reason"] == reason)
                .map(|r| r["decision"].clone())
        };
        for list in [&answer["reasons"], &answer["countries"][0]["reasons"]] {
            assert_eq!(decision(list, "SLOW"), Some(json!("respond")));
            assert_eq!(decision(list, "TRAP"), Some(json!("divert")));
            assert_eq!(decision(list, "WATCH"), Some(json!("shadow")));
        }
    }

    #[test]
    fn a_lookup_is_judged_by_the_window_and_not_by_the_course_behind_it() {
        let (_dir, history) = history();
        let live = Live::new(NOW - 10_000);
        live.note(&[
            event(200, Some("ID"), "allow", "NONE"),
            event(2, None, "block", "SQLI"),
        ]);
        let short = ask(&live, &history, json!({"window": 60})).unwrap();
        assert_eq!(short["lookup"], false);
        let long = ask(&live, &history, json!({"window": 900})).unwrap();
        assert_eq!(long["lookup"], true);
    }

    #[test]
    fn no_address_path_or_header_is_ever_in_an_answer() {
        let (_dir, history) = history();
        let live = Live::new(NOW - 10_000);
        live.note(&[event(2, Some("ID"), "block", "SQLI")]);
        for body in [
            json!({}),
            json!({"window": 86_400}),
            json!({"decision": "stopped"}),
        ] {
            let text = ask(&live, &history, body).unwrap().to_string();
            for secret in [
                "192.0.2.77",
                "198.51.100.9",
                "/secret",
                "hunter2",
                "agent-with-secret",
                "authorization",
            ] {
                assert!(!text.contains(secret), "{secret} in {text}");
            }
        }
    }

    #[test]
    fn the_files_answer_when_the_ring_does_not_reach_back() {
        let (_dir, history) = history();
        // The ring started a moment ago, the requests are older.
        let live = Live::new(NOW - 5);
        let stored = [
            event(120, Some("DE"), "block", "SQLI"),
            event(100, Some("DE"), "allow", "NONE"),
        ];
        history.add(&stored, NOW);
        live.note(&stored);
        let answer = ask(&live, &history, json!({"window": 600})).unwrap();
        assert_eq!(answer["source"], "files");
        assert_eq!(answer["totals"]["requests"], 2);
        assert_eq!(answer["countries"][0]["code"], "DE");
        let text = answer.to_string();
        assert!(!text.contains("192.0.2.77") && !text.contains("hunter2"));
    }

    fn listed(back: u64, country: &str, decision: &str, lists: Value) -> Value {
        let mut event = event(back, Some(country), decision, "LISTED");
        event["lists"] = lists;
        event
    }

    #[test]
    fn the_lists_of_a_request_are_counted_and_narrow_an_answer() {
        let (_dir, history) = history();
        let live = Live::new(NOW - 10_000);
        live.note(&[
            listed(2, "ID", "block", json!(["feed", "blocked"])),
            listed(3, "ID", "allow", json!(["feed"])),
            // A name twice is one list.
            listed(4, "DE", "allow", json!(["feed", "feed"])),
            event(5, Some("DE"), "allow", "NONE"),
        ]);
        let answer = ask(&live, &history, json!({"window": 60})).unwrap();
        assert_eq!(answer["totals"]["requests"], 4);
        // A request on two lists is one listed request.
        assert_eq!(answer["listed"]["requests"], 3);
        assert_eq!(answer["listed"]["block"], 1);
        let lists = answer["lists"].as_array().unwrap();
        assert_eq!(lists.len(), 2);
        assert_eq!(
            (&lists[0]["name"], &lists[0]["requests"]),
            (&json!("feed"), &json!(3))
        );
        assert_eq!(
            (&lists[1]["name"], &lists[1]["requests"]),
            (&json!("blocked"), &json!(1))
        );
        assert_eq!(lists[1]["stopped"], 1);
        let country = |answer: &Value, code: &str| {
            let list = answer["countries"].as_array().unwrap();
            list.iter().find(|c| c["code"] == code).cloned().unwrap()
        };
        assert_eq!(country(&answer, "ID")["listed"], 2);
        assert_eq!(country(&answer, "DE")["listed"], 1);
        assert_eq!(country(&answer, "DE")["requests"], 2);
        assert_eq!(answer["latest"][0]["lists"], json!(["feed", "blocked"]));
        // What came since a cursor says how much of it was listed.
        let since = ask(&live, &history, json!({"window": 60, "after": 0})).unwrap();
        let fresh = since["fresh"].as_array().unwrap();
        let fresh = |code: &str| fresh.iter().find(|c| c["code"] == code).cloned().unwrap();
        assert_eq!(fresh("ID")["listed"], 2);
        assert_eq!(fresh("DE")["listed"], 1);

        // The filter takes a whole name.
        let only = |name: &str| ask(&live, &history, json!({"window": 60, "list": name})).unwrap();
        assert_eq!(only("feed")["totals"]["requests"], 3);
        assert_eq!(only("blocked")["totals"]["requests"], 1);
        assert_eq!(only("blocked")["countries"].as_array().unwrap().len(), 1);
        for none in ["fee", "other"] {
            assert_eq!(only(none)["totals"]["requests"], 0, "{none}");
        }
        // Only what can be the name of a list is taken as a question.
        for bad in ["feed,blocked", "FEED", "a b", "<feed>"] {
            let refused = ask(&live, &history, json!({"window": 60, "list": bad}));
            assert!(refused.unwrap_err().contains("The list filter"), "{bad}");
        }
        let both = json!({"window": 60, "list": "feed", "decision": "block"});
        assert_eq!(ask(&live, &history, both).unwrap()["totals"]["requests"], 1);
    }

    #[test]
    fn the_files_answer_with_the_lists_as_the_ring_does() {
        let (_dir, history) = history();
        let live = Live::new(NOW - 5);
        let stored = [
            listed(120, "DE", "block", json!(["feed", "blocked"])),
            listed(110, "DE", "allow", json!(["feed"])),
            event(100, Some("DE"), "allow", "NONE"),
        ];
        history.add(&stored, NOW);
        live.note(&stored);
        let answer = ask(&live, &history, json!({"window": 600})).unwrap();
        assert_eq!(answer["source"], "files");
        assert_eq!(answer["listed"]["requests"], 2);
        assert_eq!(answer["lists"][0]["name"], "feed");
        assert_eq!(answer["lists"][0]["requests"], 2);
        assert_eq!(answer["lists"][1]["name"], "blocked");
        assert_eq!(answer["countries"][0]["listed"], 2);
        let only = ask(&live, &history, json!({"window": 600, "list": "blocked"})).unwrap();
        assert_eq!(only["source"], "files");
        assert_eq!(only["totals"]["requests"], 1);
    }

    #[test]
    fn a_made_up_list_is_no_list_and_the_lists_of_an_answer_are_bounded() {
        let (_dir, history) = history();
        let live = Live::new(NOW - 10_000);
        let long = "x".repeat(MAX_NAME + 1);
        let mut events = vec![
            // Nothing in these is the name of a list.
            listed(
                2,
                "FR",
                "allow",
                json!(["Bad Name", "<script>", 7, null, long, "", "a,b"]),
            ),
            listed(2, "FR", "allow", json!("feed")),
            listed(2, "FR", "allow", json!({"feed": true})),
            // A valid name after hostile ones is taken, and at most eight of them.
            listed(2, "FR", "allow", json!(["<b>", "good"])),
            listed(
                2,
                "FR",
                "allow",
                json!(["n1", "n2", "n3", "n4", "n5", "n6", "n7", "n8", "n9"]),
            ),
        ];
        // More lists than an answer counts apart.
        events.extend((0..40).map(|n| listed(3, "FR", "allow", json!([format!("list-{n:02}")]))));
        live.note(&events);
        let answer = ask(&live, &history, json!({"window": 60})).unwrap();
        assert_eq!(answer["totals"]["requests"], 45);
        // The three without a name are on no list.
        assert_eq!(answer["listed"]["requests"], 42);
        let lists = answer["lists"].as_array().unwrap();
        assert_eq!(lists.len(), MAX_LISTS);
        let text = answer.to_string();
        for part in ["Bad Name", "script", "<b>", "a,b", "xxxxxxxx", "n9"] {
            assert!(!text.contains(part), "{part}");
        }
        let named = |name: &str| ask(&live, &history, json!({"window": 60, "list": name}));
        assert_eq!(named("good").unwrap()["totals"]["requests"], 1);
        assert_eq!(named("n8").unwrap()["totals"]["requests"], 1);
        assert_eq!(named("n9").unwrap()["totals"]["requests"], 0);
        // A list that the answer does not count apart can still be asked for.
        assert_eq!(named("list-39").unwrap()["totals"]["requests"], 1);
        // The name in a question is bounded, and has no control character.
        assert!(named(&"x".repeat(MAX_NAME + 1)).is_err());
        assert!(named("a\nb").is_err());
        assert!(named("").is_err());
    }

    #[test]
    fn the_cursor_counts_each_request_once() {
        let (_dir, history) = history();
        let live = Live::new(NOW - 10_000);
        live.note(&[
            event(1, Some("ID"), "block", "SQLI"),
            event(1, Some("ID"), "allow", "NONE"),
        ]);
        let first = ask(&live, &history, json!({})).unwrap();
        assert_eq!(first["fresh"][0]["requests"], 2);
        let cursor = first["cursor"].as_u64().unwrap();
        let again = ask(&live, &history, json!({"after": cursor})).unwrap();
        assert!(again["fresh"].as_array().unwrap().is_empty());
        live.note(&[event(0, Some("FR"), "block", "XSS")]);
        let next = ask(&live, &history, json!({"after": cursor})).unwrap();
        assert_eq!(next["fresh"].as_array().unwrap().len(), 1);
        assert_eq!(next["fresh"][0]["code"], "FR");
        // A cursor from the future, as after a restart, falls back to the last seconds.
        let stale = ask(&live, &history, json!({"after": 9_999_999})).unwrap();
        assert!(!stale["fresh"].as_array().unwrap().is_empty());
    }

    #[test]
    fn filters_narrow_everything() {
        let (_dir, history) = history();
        let live = Live::new(NOW - 10_000);
        live.note(&[
            event(2, Some("ID"), "block", "SQLI"),
            event(2, Some("ID"), "divert", "TRAP"),
            event(2, Some("DE"), "allow", "NONE"),
        ]);
        let only = |body| ask(&live, &history, body).unwrap()["totals"]["requests"].clone();
        assert_eq!(only(json!({"decision": "block"})), 1);
        assert_eq!(only(json!({"decision": "stopped"})), 2);
        assert_eq!(only(json!({"reason": "TRAP"})), 1);
        assert_eq!(
            only(json!({"route": "login", "domain": "shop.example.com"})),
            3
        );
        assert_eq!(only(json!({"domain": "other.example.com"})), 0);
    }

    #[test]
    fn hostile_questions_are_refused() {
        let (_dir, history) = history();
        let live = Live::new(NOW);
        let long = "x".repeat(300);
        for body in [
            json!({"window": 4}),
            json!({"window": 86_401}),
            json!({"window": 0}),
            json!({"decision": "pass"}),
            json!({"decision": "block; drop"}),
            json!({"domain": long}),
            json!({"route": "a".repeat(65)}),
            json!({"reason": "line\nbreak"}),
            json!({"reason": ""}),
            json!({"window": "60"}),
            json!({"address": "192.0.2.1"}),
            json!({"after": -1}),
        ] {
            assert!(ask(&live, &history, body.clone()).is_err(), "{body}");
        }
        assert!(ask(&live, &history, json!({"window": 5})).is_ok());
        assert!(ask(&live, &history, json!({"window": 86_400})).is_ok());
    }

    #[test]
    fn hostile_events_are_bounded_or_dropped() {
        let (_dir, history) = history();
        let live = Live::new(NOW - 10_000);
        let mut events = vec![
            json!({"decision": "block"}),
            json!({"timestamp": "now", "decision": "block"}),
            json!({"timestamp": NOW, "weight": -5.0, "decision": "block", "country": "I"}),
            json!({"timestamp": NOW, "weight": 1e308, "decision": "block", "country": "1D"}),
            json!({"timestamp": NOW, "decision": 7, "country": "ZZZ", "route": "r\u{7}x", "host": "h".repeat(1000)}),
        ];
        // More different names than the ring keeps apart.
        events.extend((0..NAMES + 50).map(|n| {
            let mut one = event(1, Some("ID"), "block", &format!("REASON-{n}"));
            one["route"] = json!(format!("route-{n}"));
            one
        }));
        live.note(&events);
        let answer = ask(&live, &history, json!({})).unwrap();
        assert!(answer["totals"]["requests"].as_u64().unwrap() > 0);
        assert!(answer["latest"].as_array().unwrap().len() <= MAX_LATEST);
        assert!(answer["reasons"].as_array().unwrap().len() <= MAX_REASONS);
        for item in answer["latest"].as_array().unwrap() {
            assert!(item["route"].as_str().unwrap().chars().count() <= MAX_NAME);
            assert!(item["domain"].as_str().unwrap().chars().count() <= MAX_DOMAIN);
            assert!(
                !item["route"]
                    .as_str()
                    .unwrap()
                    .chars()
                    .any(char::is_control)
            );
            // A country that is not two letters is not a country.
            assert!(item["country"].is_null() || item["country"].as_str().unwrap().len() == 2);
        }
        let ring = live.ring.lock().unwrap();
        assert!(ring.names.len() <= NAMES);
    }

    #[test]
    fn the_ring_is_bounded_and_the_files_take_over() {
        let (_dir, history) = history();
        let live = Live::new(NOW - 10_000);
        let many: Vec<Value> = (0..RING + 10)
            .map(|n| {
                let mut one = event(1, Some("ID"), "allow", "NONE");
                // The first ten are the oldest.
                one["timestamp"] = json!(if n < 10 { NOW - 10 } else { NOW - 5 });
                one
            })
            .collect();
        live.note(&many);
        assert_eq!(live.ring.lock().unwrap().entries.len(), RING);
        // The ring lost requests of the last 300 seconds, so it is not complete for them.
        let answer = ask(&live, &history, json!({"window": 60})).unwrap();
        assert_eq!(answer["source"], "files");
    }

    #[test]
    fn a_shadow_request_is_let_through_and_still_listed() {
        let (_dir, history) = history();
        let live = Live::new(NOW - 10_000);
        live.note(&[
            event(2, Some("ID"), "shadow", "WATCH"),
            event(2, Some("ID"), "block", "SQLI"),
            event(2, Some("ID"), "allow", "NONE"),
        ]);
        let answer = ask(&live, &history, json!({})).unwrap();
        assert_eq!(answer["totals"]["requests"], 3);
        assert_eq!(answer["totals"]["stopped"], 1);
        assert_eq!(answer["totals"]["shadow"], 1);
        assert_eq!(answer["latest"].as_array().unwrap().len(), 2);
        let only = ask(&live, &history, json!({"decision": "shadow"})).unwrap();
        assert_eq!(only["totals"]["requests"], 1);
    }

    #[test]
    fn a_country_is_two_letters() {
        assert_eq!(country_of(Some("id")), Some(*b"ID"));
        for bad in [
            None,
            Some(""),
            Some("I"),
            Some("IDN"),
            Some("1D"),
            Some("I\n"),
            Some("\u{e9}d"),
        ] {
            assert_eq!(country_of(bad), None, "{bad:?}");
        }
    }
}
