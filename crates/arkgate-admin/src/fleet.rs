//! What the proxies report about themselves. A background thread reads the
//! metrics listener of each one. Nothing is ever sent to a proxy.

use crate::{
    Result,
    config::Proxy,
    history::{Group, History, group},
    now,
};
use serde::Serialize;
use serde_json::Value;
use std::{
    collections::{BTreeMap, HashSet, VecDeque},
    io::{Read, Write},
    net::{SocketAddr, TcpStream, ToSocketAddrs},
    sync::{Arc, Mutex},
    time::Duration,
};

const EVERY: Duration = Duration::from_secs(5);
const TIMEOUT: Duration = Duration::from_secs(2);
const MAX_ANSWER: u64 = 16 << 20;
const MINUTES: usize = 60;
/// Events of each kind, allowed and other, that one answer holds.
const MAX_EVENTS: usize = 500;
/// Most replicas that one service name can stand for.
const MAX_FOUND: usize = 200;

#[derive(Clone, Debug, Default, Serialize)]
pub struct Replica {
    pub name: String,
    pub up: bool,
    /// When the last answer arrived, or zero.
    pub seen: u64,
    /// The policy version, as `number-hash`.
    pub version: String,
    pub sequence: u64,
    /// The last attempt to load a policy failed.
    pub reload_failing: bool,
    pub recovered: bool,
}

/// Requests in one minute.
#[derive(Clone, Debug, Default)]
struct Minute {
    start: u64,
    groups: BTreeMap<Group, u64>,
    /// Inspection times as cumulative counts per upper bound in seconds.
    engine: Vec<(f64, u64)>,
}

#[derive(Clone, Debug, Default, PartialEq)]
struct Counters {
    groups: BTreeMap<Group, u64>,
    engine: Vec<(f64, u64)>,
    reload_failures: u64,
    version: String,
    recovered: bool,
    /// When the process started, if the proxy says so.
    started: Option<u64>,
}

#[derive(Default)]
struct Inner {
    members: Vec<Member>,
    minutes: VecDeque<Minute>,
}

/// One replica and what it last answered.
#[derive(Default)]
struct Member {
    replica: Replica,
    last: Option<Counters>,
    events: Vec<Value>,
    /// The events were read before, so the next ones are compared with them.
    read: bool,
    /// Counted requests per group that no stored event stands for yet.
    open: BTreeMap<Group, f64>,
}

impl Minute {
    /// Adds what happened between two readings of one proxy.
    fn add(&mut self, last: &Counters, next: &Counters) {
        for (group, delta) in growth(last, next) {
            *self.groups.entry(group.clone()).or_default() += delta;
        }
        for (slot, &(bound, count)) in next.engine.iter().enumerate() {
            let old = last.engine.get(slot).map_or(0, |v| v.1);
            if self.engine.len() <= slot {
                self.engine.push((bound, 0));
            }
            self.engine[slot].1 += since(count, old);
        }
    }
}

/// A counter that went down belongs to a restarted proxy.
fn since(new: u64, old: u64) -> u64 {
    if new >= old { new - old } else { new }
}

/// Groups with new requests between two readings of one proxy.
fn growth<'a>(last: &'a Counters, next: &'a Counters) -> impl Iterator<Item = (&'a Group, u64)> {
    let grown = next.groups.iter().map(|(group, &count)| {
        let old = last.groups.get(group).copied().unwrap_or(0);
        (group, since(count, old))
    });
    grown.filter(|(_, delta)| *delta > 0)
}

/// Upper bound in milliseconds of the time that 99% of inspections took.
fn slowest<'a>(buckets: impl Iterator<Item = &'a Minute>) -> Option<f64> {
    let mut engine: Vec<(f64, u64)> = Vec::new();
    for bucket in buckets {
        for (slot, &(bound, count)) in bucket.engine.iter().enumerate() {
            if engine.len() <= slot {
                engine.push((bound, 0));
            }
            engine[slot].1 += count;
        }
    }
    let total = engine.last().map_or(0, |v| v.1);
    let wanted = total - total / 100;
    let bound = engine.iter().find(|v| v.1 >= wanted).map(|v| v.0 * 1000.0);
    // Infinity is the last bucket and has no useful bound.
    bound.filter(|ms| total > 0 && ms.is_finite())
}

fn rows<'a>(groups: impl IntoIterator<Item = (&'a Group, u64)>) -> Vec<Row> {
    let row = |((route, reason, decision), count): (&Group, u64)| Row {
        route: route.clone(),
        reason: reason.clone(),
        decision: decision.clone(),
        count,
    };
    groups.into_iter().map(row).collect()
}

impl Member {
    fn new(name: String) -> Self {
        let mut member = Self::default();
        member.replica.name = name;
        member
    }

    /// The events that the last answer did not have, each with the number of
    /// requests that it stands for. A proxy keeps only its latest events, so
    /// under load its counters know about more requests than its events.
    ///
    /// Every counted request goes to exactly one event: what the counters of
    /// a group grew by is spread over its new events, and what is left waits
    /// for the next ones. `stored` says whether an event is in the history.
    fn fresh(
        &mut self,
        events: &[Value],
        next: &Counters,
        stored: &dyn Fn(u64, u64) -> bool,
    ) -> Vec<Value> {
        let id = |e: &Value| {
            let number = |key: &str| e[key].as_u64().unwrap_or(0);
            (number("timestamp"), number("request_id"))
        };
        let known: HashSet<_> = self.events.iter().map(id).collect();
        // The first events after a start are older than the first counters,
        // so nothing is known about how many requests they stand for.
        let first = !std::mem::replace(&mut self.read, true);
        if first {
            self.open.clear();
        } else if let Some(last) = &self.last {
            for (group, delta) in growth(last, next) {
                *self.open.entry(group.clone()).or_default() += delta as f64;
            }
        }
        let new = events.iter().filter(|e| {
            let (time, number) = id(e);
            e.is_object() && !known.contains(&(time, number)) && !(first && stored(time, number))
        });
        let mut groups: BTreeMap<Group, Vec<&Value>> = BTreeMap::new();
        for event in new {
            groups.entry(group(event)).or_default().push(event);
        }
        let mut fresh = Vec::new();
        for (group, events) in groups {
            let here = events.len() as f64;
            // A group that the counters do not have cannot be weighed.
            let sum = if first || !next.groups.contains_key(&group) {
                here
            } else {
                std::mem::take(self.open.entry(group).or_default()).max(0.0)
            };
            for event in events {
                let mut event = event.clone();
                event["replica"] = Value::from(self.replica.name.as_str());
                event["weight"] = Value::from(sum / here);
                fresh.push(event);
            }
        }
        fresh
    }
}

#[derive(Clone)]
pub struct Fleet(Arc<Mutex<Inner>>);

#[derive(Debug, Serialize)]
pub struct Point {
    pub start: u64,
    pub total: u64,
    pub blocked: u64,
    pub shadow: u64,
}

#[derive(Debug, Serialize)]
pub struct Row {
    pub route: String,
    pub reason: String,
    pub decision: String,
    pub count: u64,
}

#[derive(Debug, Serialize)]
pub struct Overview {
    pub replicas: Vec<Replica>,
    pub points: Vec<Point>,
    /// Groups that were not a plain allow in the same period, largest first.
    pub reasons: Vec<Row>,
    /// Upper bound in milliseconds of the time that 99% of inspections took.
    pub inspection_ms: Option<f64>,
}

fn push_clickhouse(queue: &Option<crate::clickhouse::Queue>, events: &[Value]) {
    if let Some(queue) = queue {
        for event in events {
            let _ = queue.push(event.clone());
        }
    }
}

impl Fleet {
    pub fn new(proxies: &[Proxy]) -> Self {
        let fleet = Self(Arc::default());
        // A service name stands for its replicas until they are found.
        fleet.list(proxies.iter().map(|p| p.name.clone()).collect());
        fleet
    }

    /// Sets who belongs to the fleet. Who stays keeps the last answer.
    fn list(&self, names: Vec<String>) {
        let Ok(mut inner) = self.0.lock() else { return };
        let mut old = std::mem::take(&mut inner.members);
        let keep = |name: String| match old.iter().position(|m| m.replica.name == name) {
            Some(at) => old.swap_remove(at),
            None => Member::new(name),
        };
        inner.members = names.into_iter().map(keep).collect();
    }

    pub fn watch(
        &self,
        proxies: Vec<Proxy>,
        history: Arc<History>,
        clickhouse: Option<crate::clickhouse::Queue>,
    ) -> Result<()> {
        let fleet = self.clone();
        let mut found = vec![Vec::new(); proxies.len()];
        let run = move || {
            loop {
                for (proxy, targets) in proxies.iter().zip(&mut found) {
                    // A failed lookup says nothing about the replicas.
                    if let Ok(now) = locate(proxy) {
                        *targets = now;
                    }
                }
                // Two replicas with one name would share their counters.
                let mut taken = HashSet::new();
                for (name, addr) in found.iter_mut().flatten() {
                    if !taken.insert(name.clone()) {
                        *name = format!("{name} {addr}");
                        taken.insert(name.clone());
                    }
                }
                let names = proxies.iter().zip(&found).flat_map(|(proxy, targets)| {
                    let missing = targets.is_empty().then(|| proxy.name.clone());
                    missing
                        .into_iter()
                        .chain(targets.iter().map(|t| t.0.clone()))
                });
                fleet.list(names.collect());
                for (name, addr) in found.iter().flatten() {
                    // The counters come last and so include every event.
                    let events = fetch(*addr, "/events")
                        .ok()
                        .and_then(|text| serde_json::from_str::<Vec<Value>>(&text).ok());
                    let answer = fetch(*addr, "/metrics").map(|t| parse(&t)).ok();
                    let stored = |time, number| history.has(name, time, number);
                    let fresh = fleet.record(name, answer, events, &stored, now());
                    history.add(&fresh, now());
                    push_clickhouse(&clickhouse, &fresh);
                }
                // Old requests also go when no proxy answers.
                history.add(&[], now());
                std::thread::sleep(EVERY);
            }
        };
        let thread = std::thread::Builder::new().name("fleet".into());
        thread.spawn(run)?;
        Ok(())
    }

    /// Takes in what a proxy answered and returns the events that are new.
    fn record(
        &self,
        name: &str,
        answer: Option<Counters>,
        events: Option<Vec<Value>>,
        stored: &dyn Fn(u64, u64) -> bool,
        now: u64,
    ) -> Vec<Value> {
        let mut fresh = Vec::new();
        let Ok(mut guard) = self.0.lock() else {
            return fresh;
        };
        let inner = &mut *guard;
        let Some(member) = inner.members.iter_mut().find(|m| m.replica.name == name) else {
            return fresh;
        };
        // A proxy that started again counts from zero, also when it has
        // passed its old numbers by now. Its old events are gone as well.
        if let (Some(last), Some(next)) = (&member.last, &answer)
            && next.started.is_some()
            && next.started != last.started
        {
            member.events.clear();
            member.last = Some(Counters {
                reload_failures: next.reload_failures,
                started: next.started,
                ..Counters::default()
            });
        }
        // Without new counters the events wait for the next reading.
        if let (Some(events), Some(next)) = (events, &answer) {
            fresh = member.fresh(&events, next, stored);
            member.events = events;
        } else if let (Some(last), Some(next)) = (&member.last, &answer) {
            for (group, delta) in growth(last, next) {
                *member.open.entry(group.clone()).or_default() += delta as f64;
            }
        }
        let replica = &mut member.replica;
        replica.up = answer.is_some();
        let Some(next) = answer else { return fresh };
        replica.seen = now;
        replica.version = next.version.clone();
        let number = next.version.split('-').next().and_then(|n| n.parse().ok());
        replica.sequence = number.unwrap_or(0);
        replica.recovered = next.recovered;
        // The first reading only sets the starting point: the counters may
        // cover days before this process started.
        let start = now - now % 60;
        if inner.minutes.back().is_none_or(|m| m.start < start) {
            inner.minutes.push_back(Minute {
                start,
                ..Minute::default()
            });
        }
        while inner.minutes.len() > MINUTES {
            inner.minutes.pop_front();
        }
        if let (Some(last), Some(minute)) = (&member.last, inner.minutes.back_mut()) {
            minute.add(last, &next);
        }
        if let Some(last) = &member.last {
            replica.reload_failing = next.reload_failures > last.reload_failures;
        }
        member.last = Some(next);
        fresh
    }

    /// What each proxy said last.
    pub fn replicas(&self) -> Vec<Replica> {
        let Ok(inner) = self.0.lock() else {
            return Vec::new();
        };
        inner.members.iter().map(|m| m.replica.clone()).collect()
    }

    pub fn overview(&self, now: u64) -> Overview {
        let Ok(inner) = self.0.lock() else {
            return Overview {
                replicas: Vec::new(),
                points: Vec::new(),
                reasons: Vec::new(),
                inspection_ms: None,
            };
        };
        let first = (now - now % 60).saturating_sub(60 * (MINUTES as u64 - 1));
        // A clock that was set back leaves minutes that are still to come.
        let shown = |m: &&Minute| m.start >= first && m.start <= now;
        let recent: Vec<&Minute> = inner.minutes.iter().filter(shown).collect();
        let mut groups: BTreeMap<&Group, u64> = BTreeMap::new();
        let mut points = Vec::new();
        for minute in &recent {
            let mut point = Point {
                start: minute.start,
                total: 0,
                blocked: 0,
                shadow: 0,
            };
            for (group, count) in &minute.groups {
                point.total += count;
                match group.2.as_str() {
                    "allow" => continue,
                    "shadow" => point.shadow += count,
                    "block" => point.blocked += count,
                    _ => {}
                }
                *groups.entry(group).or_default() += count;
            }
            points.push(point);
        }
        let mut reasons = rows(groups);
        reasons.sort_by_key(|row| std::cmp::Reverse(row.count));
        reasons.truncate(50);
        Overview {
            replicas: inner.members.iter().map(|m| m.replica.clone()).collect(),
            points,
            reasons,
            inspection_ms: slowest(recent.into_iter()),
        }
    }

    /// The latest events of all proxies, newest first.
    pub fn events(&self) -> Vec<Value> {
        let Ok(inner) = self.0.lock() else {
            return Vec::new();
        };
        let mut events = Vec::new();
        for member in &inner.members {
            for event in member.events.iter().filter(|e| e.is_object()) {
                let mut event = event.clone();
                event["replica"] = Value::from(member.replica.name.as_str());
                events.push(event);
            }
        }
        let order = |e: &Value| (e["timestamp"].as_u64(), e["request_id"].as_u64());
        events.sort_by_key(|e| std::cmp::Reverse(order(e)));
        let mut kept = [0; 2];
        events.retain(|e| {
            let kind = &mut kept[usize::from(e["decision"] == "allow")];
            *kind += 1;
            *kind <= MAX_EVENTS
        });
        events
    }
}

/// The replicas behind a `proxy` line, by name and metrics address.
fn locate(proxy: &Proxy) -> Result<Vec<(String, SocketAddr)>> {
    if let Some(addr) = proxy.metrics {
        return Ok(vec![(proxy.name.clone(), addr)]);
    }
    let service = proxy.find.as_deref().ok_or("no address")?;
    let mut found: Vec<SocketAddr> = service.to_socket_addrs()?.collect();
    found.sort();
    found.dedup();
    found.truncate(MAX_FOUND);
    let name = |addr: &SocketAddr| format!("{} {}", proxy.name, addr.ip());
    Ok(found.iter().map(|addr| (name(addr), *addr)).collect())
}

fn fetch(addr: SocketAddr, path: &str) -> Result<String> {
    let mut stream = TcpStream::connect_timeout(&addr, TIMEOUT)?;
    stream.set_read_timeout(Some(TIMEOUT))?;
    stream.set_write_timeout(Some(TIMEOUT))?;
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
        addr
    )?;
    let mut bytes = Vec::new();
    stream.take(MAX_ANSWER).read_to_end(&mut bytes)?;
    let text = String::from_utf8(bytes)?;
    let (head, body) = text.split_once("\r\n\r\n").ok_or("incomplete answer")?;
    let status = head.split(' ').nth(1);
    if status != Some("200") {
        return Err("unexpected status".into());
    }
    Ok(body.to_owned())
}

/// Reads the counters that matter from the Prometheus text format.
fn parse(text: &str) -> Counters {
    let mut counters = Counters::default();
    for line in text.lines().filter(|l| !l.starts_with('#')) {
        let Some((name, labels, value)) = sample(line) else {
            continue;
        };
        let label = |key: &str| {
            let found = labels.iter().find(|(k, _)| k == key);
            found.map_or_else(String::new, |(_, v)| v.clone())
        };
        match name {
            "arkgate_decisions_total" => {
                let group = (label("route"), label("reason"), label("decision"));
                *counters.groups.entry(group).or_default() += value as u64;
            }
            "arkgate_engine_seconds_bucket" => {
                let bound = label("le").parse().unwrap_or(f64::INFINITY);
                counters.engine.push((bound, value as u64));
            }
            "arkgate_reload_total" if label("result") == "failure" => {
                counters.reload_failures = value as u64;
            }
            "arkgate_reload_total" if label("result") == "recovered" => {
                counters.recovered = true;
            }
            "arkgate_policy_info" if value == 1.0 => counters.version = label("version"),
            "process_start_time_seconds" => counters.started = Some(value as u64),
            _ => {}
        }
    }
    // A later successful load ends the recovery from the cache.
    if text.contains("arkgate_reload_total{result=\"success\"}") {
        counters.recovered = false;
    }
    counters
}

type Labels = Vec<(String, String)>;

fn sample(line: &str) -> Option<(&str, Labels, f64)> {
    let Some((name, rest)) = line.split_once('{') else {
        let (name, value) = line.split_once(' ')?;
        return Some((name, Vec::new(), value.trim().parse().ok()?));
    };
    let mut labels = Vec::new();
    let mut rest = rest;
    while !rest.starts_with('}') {
        let (key, after) = rest.trim_start_matches(',').split_once("=\"")?;
        let mut value = String::new();
        let mut chars = after.char_indices();
        let end = loop {
            match chars.next()? {
                (at, '"') => break at,
                (_, '\\') => value.push(match chars.next()?.1 {
                    'n' => '\n',
                    other => other,
                }),
                (_, other) => value.push(other),
            }
        };
        labels.push((key.to_owned(), value));
        rest = &after[end + 1..];
    }
    Some((name, labels, rest[1..].trim().parse().ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn metrics(allow: u64, block: u64, version: &str) -> Counters {
        parse(&format!(
            "# HELP x y\n\
             arkgate_decisions_total{{decision=\"allow\",mode=\"waf\",reason=\"NONE\",route=\"a\"}} {allow}\n\
             arkgate_decisions_total{{decision=\"block\",mode=\"waf\",reason=\"R\\\"1\",route=\"a\"}} {block}\n\
             arkgate_engine_seconds_bucket{{le=\"0.001\"}} {allow}\n\
             arkgate_engine_seconds_bucket{{le=\"+Inf\"}} {}\n\
             arkgate_engine_seconds_sum 0.5\n\
             arkgate_reload_total{{result=\"startup\"}} 1\n\
             arkgate_policy_info{{version=\"{version}\"}} 1\n",
            allow + block
        ))
    }

    fn fleet(names: &[&str]) -> Fleet {
        let proxy = |name: &&str| Proxy {
            name: (*name).into(),
            metrics: Some("127.0.0.1:1".parse().unwrap()),
            find: None,
        };
        Fleet::new(&names.iter().map(proxy).collect::<Vec<_>>())
    }

    #[test]
    fn clickhouse_receives_the_same_weighted_fresh_events() {
        let fleet = fleet(&["a"]);
        let fresh = fleet.record(
            "a",
            Some(metrics(10, 0, "1-a")),
            Some(vec![serde_json::json!({
                "timestamp": 1,
                "request_id": 1,
                "decision": "allow",
                "reasons": [],
                "shadow_reasons": []
            })]),
            &|_, _| false,
            10,
        );
        let queue = crate::clickhouse::Queue::new();
        push_clickhouse(&Some(queue.clone()), &fresh);
        assert_eq!(queue.batch(), fresh);
        assert!(queue.batch()[0]["weight"].is_number());
        assert_eq!(queue.batch()[0]["replica"], "a");
    }

    #[test]
    fn only_growth_since_the_first_reading_counts() {
        let fleet = fleet(&["a", "b"]);
        let at = 1_000_020;
        fleet.record(
            "a",
            Some(metrics(1000, 50, "3-abc")),
            None,
            &|_, _| false,
            at,
        );
        fleet.record("b", None, None, &|_, _| false, at);
        let view = fleet.overview(at);
        assert_eq!(view.points[0].total, 0);
        assert!(view.replicas[0].up && !view.replicas[1].up);
        assert_eq!(view.replicas[0].sequence, 3);
        fleet.record(
            "a",
            Some(metrics(1100, 51, "4-def")),
            None,
            &|_, _| false,
            at + 5,
        );
        // Restarted: the new counters start at zero.
        fleet.record(
            "a",
            Some(metrics(10, 2, "4-def")),
            None,
            &|_, _| false,
            at + 60,
        );
        let view = fleet.overview(at + 60);
        let seen: Vec<_> = view.points.iter().map(|p| (p.total, p.blocked)).collect();
        assert_eq!(seen, [(101, 1), (12, 2)]);
        assert_eq!(view.reasons.len(), 1);
        assert_eq!(view.reasons[0].reason, "R\"1");
        assert_eq!(view.reasons[0].count, 3);
        assert_eq!(view.inspection_ms, None);
        assert!(fleet.overview(at + 7200).points.is_empty());
    }

    #[test]
    fn events_are_merged_and_named() {
        let fleet = fleet(&["a", "b"]);
        let event = |time: u64| serde_json::json!({"timestamp": time, "request_id": 1});
        fleet.record(
            "a",
            Some(metrics(1, 0, "1-a")),
            Some(vec![event(1), event(3)]),
            &|_, _| false,
            10,
        );
        fleet.record(
            "b",
            Some(metrics(1, 0, "1-a")),
            Some(vec![event(2), Value::Null]),
            &|_, _| false,
            10,
        );
        let events = fleet.events();
        let order: Vec<_> = events
            .iter()
            .map(|e| e["replica"].as_str().unwrap())
            .collect();
        assert_eq!(order, ["a", "b", "a"]);
    }

    #[test]
    fn allowed_requests_never_push_out_the_others() {
        let fleet = fleet(&["a"]);
        let event = |time: u64, decision: &str| serde_json::json!({"timestamp": time, "request_id": 1, "decision": decision});
        let mut all = vec![event(1, "block")];
        all.extend((2..2000).map(|time| event(time, "allow")));
        fleet.record(
            "a",
            Some(metrics(1, 0, "1-a")),
            Some(all),
            &|_, _| false,
            10,
        );
        let events = fleet.events();
        assert_eq!(events.len(), MAX_EVENTS + 1);
        assert_eq!(events.last().unwrap()["decision"], "block");
    }

    #[test]
    fn new_events_stand_for_every_counted_request() {
        let fleet = fleet(&["a"]);
        let event = |id: u64, decision: &str| {
            let reasons = if decision == "allow" {
                vec![]
            } else {
                vec!["R\"1"]
            };
            serde_json::json!({"timestamp": id, "request_id": id, "route": "a",
                "decision": decision, "reasons": reasons, "shadow_reasons": []})
        };
        let allowed =
            |ids: std::ops::Range<u64>| ids.map(|id| event(id, "allow")).collect::<Vec<_>>();
        let old = |time: u64, _: u64| time <= 40;
        let read = |allow, block, events| {
            let answer = Some(metrics(allow, block, "1-a"));
            fleet.record("a", answer, Some(events), &old, 1000)
        };
        let sum = |events: &[Value]| -> f64 {
            events.iter().map(|e| e["weight"].as_f64().unwrap()).sum()
        };
        // What is stored already does not come again after a restart.
        assert_eq!(read(900, 0, allowed(1..51)).len(), 10);
        // Quiet: each event is one request.
        assert_eq!(sum(&read(910, 0, allowed(1..61))), 10.0);
        // An event that comes before its count takes nothing from the others,
        // and a count that comes before its event waits for it.
        assert_eq!(sum(&read(912, 0, allowed(1..64))), 2.0);
        assert!(read(914, 0, allowed(1..64)).is_empty());
        assert_eq!(sum(&read(914, 0, allowed(1..65))), 2.0);
        // Busy: the list turned over completely.
        let mut events = allowed(1000..1500);
        events.push(event(9000, "block"));
        let fresh = read(2914, 1, events.clone());
        assert_eq!((fresh.len(), sum(&fresh)), (501, 2001.0));
        assert_eq!(fresh.last().unwrap()["weight"], 1.0);
        // The proxy had counted 20 requests whose events it gave out later.
        // They do not count twice.
        let mut later = allowed(1020..1520);
        later.push(event(9000, "block"));
        let fresh = read(2914, 1, later.clone());
        assert_eq!((fresh.len(), sum(&fresh)), (20, 0.0));
        // Without the counters nothing is taken in yet.
        let none = fleet.record("a", None, Some(allowed(2000..2010)), &old, 1000);
        assert!(none.is_empty());
        assert_eq!(sum(&read(2924, 1, allowed(2000..2010))), 10.0);
    }

    #[test]
    fn a_proxy_that_started_again_counts_from_zero() {
        let fleet = fleet(&["a"]);
        let event = |id: u64| {
            serde_json::json!({"timestamp": id, "request_id": id, "route": "a",
                "decision": "allow", "reasons": [], "shadow_reasons": []})
        };
        let read = |started: u64, allow: u64, ids: std::ops::Range<u64>| {
            let mut answer = metrics(allow, 0, "1-a");
            answer.started = Some(started);
            let events = ids.map(event).collect();
            let fresh = fleet.record("a", Some(answer), Some(events), &|_, _| false, 1000);
            fresh
                .iter()
                .map(|e| e["weight"].as_f64().unwrap())
                .sum::<f64>()
                .round()
        };
        read(1, 900, 400..900);
        // It served 1,200 requests after its restart and before this reading.
        assert_eq!(read(2, 1200, 5000..5500), 1200.0);
        assert_eq!(fleet.overview(1000).points[0].total, 1200);
    }

    #[test]
    fn replicas_come_and_go_and_their_requests_stay() {
        let fleet = fleet(&["a", "b"]);
        let at = 1_000_020;
        let event = serde_json::json!({"timestamp": 1, "request_id": 1});
        fleet.record("a", Some(metrics(10, 0, "1-a")), None, &|_, _| false, at);
        fleet.record(
            "a",
            Some(metrics(15, 0, "1-a")),
            Some(vec![event]),
            &|_, _| false,
            at,
        );
        fleet.list(vec!["c".into(), "a".into()]);
        let view = fleet.overview(at);
        let names: Vec<_> = view.replicas.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, ["c", "a"]);
        assert!(!view.replicas[0].up && view.replicas[1].up);
        fleet.record("a", Some(metrics(16, 0, "1-a")), None, &|_, _| false, at);
        fleet.record("b", Some(metrics(99, 0, "1-a")), None, &|_, _| false, at);
        fleet.list(vec!["c".into()]);
        assert_eq!(fleet.overview(at).points[0].total, 6);
        assert!(fleet.events().is_empty());
    }

    #[test]
    fn a_service_name_stands_for_each_of_its_addresses() {
        let proxy = |find: &str| Proxy {
            name: "pod".into(),
            metrics: None,
            find: Some(find.into()),
        };
        let found = locate(&proxy("127.0.0.1:9090")).unwrap();
        let addr = "127.0.0.1:9090".parse().unwrap();
        assert_eq!(found, [("pod 127.0.0.1".to_owned(), addr)]);
        assert!(locate(&proxy("name.invalid:9090")).is_err());
    }

    #[test]
    fn broken_lines_are_skipped() {
        for line in ["", "x", "x{", "x{a=\"b", "x{a=\"b\"} y", "x{a} 1"] {
            assert!(sample(line).is_none(), "{line}");
        }
    }
}
