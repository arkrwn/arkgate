//! What the proxies report about themselves. A background thread reads the
//! metrics listener of each one. Nothing is ever sent to a proxy.

use crate::{
    Result,
    config::Proxy,
    history::{Group, History, group},
    now,
};
use arkgate_state::{address, deadline::Deadline};
use serde::Serialize;
use serde_json::Value;
use std::{
    collections::{BTreeMap, HashSet, VecDeque},
    io::{Read, Write},
    net::{SocketAddr, ToSocketAddrs},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

const EVERY: Duration = Duration::from_secs(5);
/// Both pages of one replica, from before the first connection to the last
/// byte of the second answer.
const REPLICA: Duration = Duration::from_secs(3);
/// The most that one connection attempt takes of that.
const CONNECT: Duration = Duration::from_secs(1);
/// All replicas of one round together. A replica whose turn does not come
/// is the first of the next round.
const ROUND: Duration = Duration::from_secs(10);

/// The time limits of the reading. The tests make them shorter.
#[derive(Clone, Copy)]
struct Limits {
    round: Duration,
    each: Duration,
    connect: Duration,
    /// The pause between two rounds.
    every: Duration,
}

const LIMITS: Limits = Limits {
    round: ROUND,
    each: REPLICA,
    connect: CONNECT,
    every: EVERY,
};

impl Limits {
    /// How many turns a round has when every replica uses its whole time.
    fn turns(&self) -> usize {
        let after = self.round.saturating_sub(self.each).as_nanos();
        (after / self.each.as_nanos().max(1)) as usize + 1
    }

    /// How old the last turn of a replica may be before what it said then
    /// stops to count: the time in which `replicas` all have a turn when
    /// every one of them uses its whole time, and one round more.
    fn stale(&self, replicas: usize) -> Duration {
        let rounds = replicas.div_ceil(self.turns()) + 1;
        (self.round + self.every).saturating_mul(rounds as u32)
    }
}

/// What the thread keeps from one round to the next.
#[derive(Default)]
struct Rounds {
    /// The replicas of each `proxy` line, as the last lookup found them.
    found: Vec<Vec<(String, SocketAddr)>>,
    /// The line was named in the log for the addresses that are left out.
    warned: Vec<bool>,
    /// More replicas than are read were named in the log.
    crowded: bool,
    /// The number of the last turn of each replica that is in the list
    /// now, by its `proxy` line and its address. Who has none was never
    /// asked. A name is not used: it can pass from one replica to another
    /// when the answer of a lookup changes.
    asked: std::collections::HashMap<(usize, SocketAddr), u64>,
    /// The turns that were given since the start.
    turn: u64,
}
/// The largest `/metrics` page that is read, head included. A page with
/// 500 series of requests has 50 KiB, so this is room for about 20000.
const MAX_METRICS: usize = 2 << 20;
/// The largest `/events` page that is read, head included. A proxy keeps
/// 1000 events, and one with every field at its limit has 4531 bytes.
const MAX_PAGE: usize = 6 << 20;
const MINUTES: usize = 60;
/// Events of each kind, allowed and other, that one answer holds. A proxy
/// serves as many in one page, and more than that is not taken from one.
const MAX_EVENTS: usize = 500;
/// The largest number that a counter of a page may show. Every whole
/// number up to it is exact in the text format.
const MAX_COUNT: f64 = 9_007_199_254_740_992.0;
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
    /// Pools of the proxy with their health, breaker and ejections, from
    /// its gauges. Empty for a proxy without a pool.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub pools: Vec<PoolView>,
    /// Splits of the proxy with the weight of each side.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub splits: Vec<SplitView>,
}

/// Most pools, splits and sides that are read from one proxy. A proxy has
/// at most 64 pools and 32 splits of 4 sides.
const MAX_POOLS: usize = 64;
const MAX_SPLITS: usize = 32;
const MAX_SIDES: usize = 4;

/// Endpoints of one pool by state.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct PoolView {
    pub name: String,
    pub usable: u64,
    pub unhealthy: u64,
    pub ejected: u64,
    pub half_open: u64,
    /// `closed`, `open` or `half-open`, when the pool has a breaker.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub breaker: Option<&'static str>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct SplitView {
    pub name: String,
    pub sides: Vec<(String, u64)>,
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
    /// The names of the process file, if the proxy publishes all of them.
    declared: Option<Declared>,
    pools: BTreeMap<String, PoolView>,
    splits: BTreeMap<String, Vec<(String, u64)>>,
}

#[derive(Default)]
struct Inner {
    /// Addresses behind a service name that were left out since the start,
    /// because they are not inside the organisation.
    refused: u64,
    members: Vec<Member>,
    minutes: VecDeque<Minute>,
}

/// The address lists and honeypot upstreams that the process file of a proxy
/// declares, as its metrics page says. Names only.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Declared {
    pub lists: std::collections::BTreeSet<String>,
    pub honeypots: std::collections::BTreeSet<String>,
}

/// The most names of each kind that are taken from one page, and the
/// longest one.
const MAX_DECLARED: usize = 128;
const MAX_DECLARED_NAME: usize = 128;

/// One replica and what it last answered.
#[derive(Default)]
struct Member {
    replica: Replica,
    last: Option<Counters>,
    events: Vec<Value>,
    /// When the replica had its last turn, whatever it answered.
    asked: Option<Instant>,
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

    /// Forgets what was read of the events of each replica. A process that
    /// becomes the leader reads them again, and the history says which of
    /// them it has. The weights of the first events are then not exact.
    pub(crate) fn restart_reading(&self) {
        let Ok(mut inner) = self.0.lock() else { return };
        for member in &mut inner.members {
            member.read = false;
            member.events.clear();
            member.open.clear();
        }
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
        let mut rounds = Rounds::default();
        let run = move || {
            loop {
                fleet.pass(
                    &proxies,
                    &mut rounds,
                    &system,
                    LIMITS,
                    &history,
                    &clickhouse,
                );
                std::thread::sleep(EVERY);
            }
        };
        let thread = std::thread::Builder::new().name("fleet".into());
        thread.spawn(run)?;
        Ok(())
    }

    /// One round: looks the names up, gives the replicas their turns and
    /// takes in what they answer. The replica whose last turn is the
    /// longest ago is the first, and one that never had a turn comes before
    /// all others, so the order does not depend on where a replica stands
    /// in the answer of a lookup. A replica whose turn did not come keeps
    /// what it said last, for as long as `Limits::stale` allows. Returns how
    /// many were asked.
    fn pass(
        &self,
        proxies: &[Proxy],
        rounds: &mut Rounds,
        lookup: &dyn Fn(&str) -> std::io::Result<Vec<SocketAddr>>,
        limits: Limits,
        history: &History,
        clickhouse: &Option<crate::clickhouse::Queue>,
    ) -> usize {
        rounds.found.resize(proxies.len(), Vec::new());
        rounds.warned.resize(proxies.len(), false);
        let lines = proxies
            .iter()
            .zip(&mut rounds.found)
            .zip(&mut rounds.warned);
        for ((proxy, targets), warned) in lines {
            // A failed lookup says nothing about the replicas.
            if let Ok((now, refused)) = locate(proxy, lookup) {
                *targets = now;
                self.refuse(refused);
                // Once for a series is enough.
                if refused > 0 && !*warned {
                    eprintln!(
                        "fleet: {refused} addresses behind the name of proxy {:?} are not allowed for a proxy and are left out",
                        proxy.name
                    );
                }
                *warned = refused > 0;
            }
        }
        // All lines together have as many replicas as one name may have.
        let (mut room, mut crowded) = (MAX_FOUND, false);
        for targets in &mut rounds.found {
            crowded |= targets.len() > room;
            targets.truncate(room);
            room -= targets.len();
        }
        if crowded && !rounds.crowded {
            eprintln!(
                "fleet: the proxy lines have more than {MAX_FOUND} replicas together, the last lines are not read"
            );
        }
        rounds.crowded = crowded;
        // Two replicas with one name would share their counters.
        let mut taken = HashSet::new();
        for (name, addr) in rounds.found.iter_mut().flatten() {
            if !taken.insert(name.clone()) {
                *name = format!("{name} {addr}");
                taken.insert(name.clone());
            }
        }
        let names = proxies
            .iter()
            .zip(&rounds.found)
            .flat_map(|(proxy, targets)| {
                let missing = targets.is_empty().then(|| proxy.name.clone());
                missing
                    .into_iter()
                    .chain(targets.iter().map(|t| t.0.clone()))
            });
        self.list(names.collect());
        let mut order: Vec<(usize, &String, SocketAddr)> = Vec::new();
        for (at, targets) in rounds.found.iter().enumerate() {
            order.extend(targets.iter().map(|(name, addr)| (at, name, *addr)));
        }
        let last = |target: &(usize, &String, SocketAddr)| {
            rounds.asked.get(&(target.0, target.2)).copied()
        };
        // Stable, so replicas of the same age keep the order of the list.
        order.sort_by_key(last);
        let mut turns = Vec::new();
        let asked = round(&order, limits.round, limits.each, |(at, name, addr)| {
            let (events, answer) = ask(*addr, limits);
            let stored = |time, number| history.has(name, time, number);
            let fresh = self.record(name, answer, events, &stored, now());
            history.add(&fresh, now());
            push_clickhouse(clickhouse, &fresh);
            turns.push((*at, *addr));
        });
        let stale = limits.stale(order.len());
        // What is remembered is what is in the list now.
        let listed: HashSet<(usize, SocketAddr)> = order.iter().map(|t| (t.0, t.2)).collect();
        rounds.asked.retain(|key, _| listed.contains(key));
        for key in turns {
            rounds.turn += 1;
            rounds.asked.insert(key, rounds.turn);
        }
        self.expire(stale);
        // Old requests also go when no proxy answers.
        history.add(&[], now());
        asked
    }

    /// A replica whose last turn is too long ago does not count as
    /// answering any more.
    fn expire(&self, stale: Duration) {
        let Ok(mut inner) = self.0.lock() else { return };
        for member in &mut inner.members {
            let old = member.asked.is_none_or(|asked| asked.elapsed() > stale);
            member.replica.up &= !old;
        }
    }

    fn refuse(&self, count: usize) {
        if let Ok(mut inner) = self.0.lock() {
            inner.refused = inner.refused.saturating_add(count as u64);
        }
    }

    /// How many addresses behind service names were left out since the
    /// start, each lookup counted.
    pub fn refused(&self) -> u64 {
        self.0.lock().map_or(0, |inner| inner.refused)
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
        member.asked = Some(Instant::now());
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
        replica.pools = next.pools.values().cloned().collect();
        replica.splits = next
            .splits
            .iter()
            .map(|(name, sides)| SplitView {
                name: name.clone(),
                sides: sides.clone(),
            })
            .collect();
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
    /// The names that each answering replica says its process file declares.
    /// A replica that does not publish them, or published them cut short, is
    /// not in the list: nothing is known about it.
    pub fn declared(&self) -> Vec<(String, Declared)> {
        let Ok(inner) = self.0.lock() else {
            return Vec::new();
        };
        let found = inner.members.iter().filter(|m| m.replica.up);
        let found = found.filter_map(|m| {
            let declared = m.last.as_ref()?.declared.clone()?;
            Some((m.replica.name.clone(), declared))
        });
        found.collect()
    }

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

/// What the system says about a service name.
fn system(service: &str) -> std::io::Result<Vec<SocketAddr>> {
    Ok(service.to_socket_addrs()?.collect())
}

/// The replicas behind a `proxy` line, by name and metrics address, and how
/// many addresses of a service name were left out. An address behind a name
/// meets the rule for a `metrics` address in the file: it is inside the
/// organisation or in the range of carrier NAT. The answer of a resolver is
/// not trusted more than the file.
fn locate(
    proxy: &Proxy,
    lookup: impl Fn(&str) -> std::io::Result<Vec<SocketAddr>>,
) -> Result<(Vec<(String, SocketAddr)>, usize)> {
    if let Some(addr) = proxy.metrics {
        return Ok((vec![(proxy.name.clone(), addr)], 0));
    }
    let service = proxy.find.as_deref().ok_or("no address")?;
    let mut found = lookup(service)?;
    found.sort();
    found.dedup();
    let all = found.len();
    found.retain(|addr| address::replica(addr.ip()) && addr.port() != 0);
    let refused = all - found.len();
    found.truncate(MAX_FOUND);
    let name = |addr: &SocketAddr| format!("{} {}", proxy.name, addr.ip());
    Ok((
        found.iter().map(|addr| (name(addr), *addr)).collect(),
        refused,
    ))
}

/// Gives each target its turn, in the order of the list, while the time
/// of the round still holds a whole turn of `each`. A turn is not started
/// with less, because a target that answers within its time would be cut
/// short and counted as silent. Returns how many had their turn.
fn round<T>(targets: &[T], total: Duration, each: Duration, mut turn: impl FnMut(&T)) -> usize {
    let start = Instant::now();
    let mut asked = 0;
    for target in targets {
        if total.saturating_sub(start.elapsed()) < each {
            break;
        }
        turn(target);
        asked += 1;
    }
    asked
}

/// Reads both pages of one replica under one deadline. The counters come
/// last and so include every event.
fn ask(addr: SocketAddr, limits: Limits) -> (Option<Vec<Value>>, Option<Counters>) {
    let deadline = Deadline::new(limits.each);
    let connect = limits.connect;
    let events = fetch(&deadline, addr, "/events", MAX_PAGE, connect)
        .ok()
        .and_then(|text| serde_json::from_str::<Vec<Value>>(&text).ok())
        .map(page);
    let answer = fetch(&deadline, addr, "/metrics", MAX_METRICS, connect);
    (events, answer.ok().and_then(|text| parse(&text)))
}

/// What is taken from one page of events: as many of each kind as a proxy
/// serves, the first ones of the page.
fn page(mut events: Vec<Value>) -> Vec<Value> {
    let mut kept = [0; 2];
    events.retain(|event| {
        let kind = &mut kept[usize::from(event["decision"] == "allow")];
        *kind += 1;
        *kind <= MAX_EVENTS
    });
    events
}

fn fetch(
    deadline: &Deadline,
    addr: SocketAddr,
    path: &str,
    most: usize,
    connect: Duration,
) -> Result<String> {
    let mut stream = deadline.connect(&addr, connect)?;
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
        addr
    )?;
    let mut bytes = Vec::new();
    (&mut stream)
        .take(most as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > most {
        return Err("the answer is too large".into());
    }
    let text = String::from_utf8(bytes)?;
    let (head, body) = text.split_once("\r\n\r\n").ok_or("incomplete answer")?;
    let status = head.split(' ').nth(1);
    if status != Some("200") {
        return Err("unexpected status".into());
    }
    Ok(body.to_owned())
}

/// The series of a metrics page that the admin server reads. A page with
/// none of the first four is not the page of a proxy.
const READ: [&str; 10] = [
    "arkgate_declared_names",
    "arkgate_declared_published",
    "arkgate_upstream_endpoints",
    "arkgate_upstream_breaker_open",
    "arkgate_split_weight",
    "arkgate_decisions_total",
    "arkgate_engine_seconds_bucket",
    "arkgate_reload_total",
    "arkgate_policy_info",
    "process_start_time_seconds",
];

/// The value of a sample that the admin server reads: a whole number from 0
/// to 2^53. A time stamp may follow it, as the text format allows, and is
/// not used.
fn count(text: &str) -> Option<u64> {
    let mut words = text.split_ascii_whitespace();
    let value: f64 = words.next()?.parse().ok()?;
    let stamp = words.next().is_none_or(|word| word.parse::<i64>().is_ok());
    let whole = value.fract() == 0.0 && (0.0..=MAX_COUNT).contains(&value);
    (whole && stamp && words.next().is_none()).then_some(value as u64)
}

/// Reads the counters that matter from the Prometheus text format. Every
/// sample of a series in `READ` must be a whole number that a proxy can
/// have counted, and the page must hold a series of Arkgate. Otherwise the
/// page is not taken at all. Other series are not read and not checked.
fn parse(text: &str) -> Option<Counters> {
    let mut counters = Counters::default();
    let mut declared = Declared::default();
    let mut whole = false;
    let mut known = false;
    for line in text.lines().filter(|l| !l.starts_with('#')) {
        let name = line.split(['{', ' ']).next().unwrap_or("");
        if !READ.contains(&name) {
            continue;
        }
        let (_, labels, value) = sample(line)?;
        let value = count(value)?;
        known |= name.starts_with("arkgate_") && !name.starts_with("arkgate_declared");
        let label = |key: &str| {
            let found = labels.iter().find(|(k, _)| k == key);
            found.map_or_else(String::new, |(_, v)| v.clone())
        };
        match name {
            "arkgate_decisions_total" => {
                let group = (label("route"), label("reason"), label("decision"));
                let sum = counters.groups.entry(group).or_default();
                *sum = sum
                    .checked_add(value)
                    .filter(|sum| *sum as f64 <= MAX_COUNT)?;
            }
            "arkgate_engine_seconds_bucket" => {
                let bound = label("le").parse().unwrap_or(f64::INFINITY);
                counters.engine.push((bound, value));
            }
            "arkgate_reload_total" if label("result") == "failure" => {
                counters.reload_failures = value;
            }
            "arkgate_reload_total" if label("result") == "recovered" => {
                counters.recovered = true;
            }
            "arkgate_policy_info" if value == 1 => counters.version = label("version"),
            "arkgate_declared_published" => whole = value == 1,
            "arkgate_declared_names" if value == 1 => {
                let name = label("name");
                let names = match label("kind").as_str() {
                    "list" => &mut declared.lists,
                    "honeypot" => &mut declared.honeypots,
                    _ => continue,
                };
                if name.len() <= MAX_DECLARED_NAME && names.len() < MAX_DECLARED {
                    names.insert(name);
                }
            }
            "process_start_time_seconds" => counters.started = Some(value),
            "arkgate_upstream_endpoints" | "arkgate_upstream_breaker_open" => {
                let pool = label("upstream");
                if !counters.pools.contains_key(&pool) && counters.pools.len() >= MAX_POOLS {
                    continue;
                }
                let view = counters
                    .pools
                    .entry(pool.clone())
                    .or_insert_with(|| PoolView {
                        name: pool,
                        ..PoolView::default()
                    });
                match (name, label("state").as_str()) {
                    ("arkgate_upstream_breaker_open", _) => {
                        view.breaker = Some(match value {
                            0 => "closed",
                            1 => "open",
                            _ => "half-open",
                        });
                    }
                    (_, "usable") => view.usable = value,
                    (_, "unhealthy") => view.unhealthy = value,
                    (_, "ejected") => view.ejected = value,
                    (_, "half_open") => view.half_open = value,
                    _ => {}
                }
            }
            "arkgate_split_weight" => {
                let split = label("split");
                if !counters.splits.contains_key(&split) && counters.splits.len() >= MAX_SPLITS {
                    continue;
                }
                let sides = counters.splits.entry(split).or_default();
                if sides.len() < MAX_SIDES {
                    sides.push((label("target"), value));
                }
            }
            _ => {}
        }
    }
    // A later successful load ends the recovery from the cache.
    if text.contains("arkgate_reload_total{result=\"success\"}") {
        counters.recovered = false;
    }
    counters.declared = whole.then_some(declared);
    known.then_some(counters)
}

type Labels = Vec<(String, String)>;

/// The name, the labels and the text after them of one sample.
fn sample(line: &str) -> Option<(&str, Labels, &str)> {
    let Some((name, rest)) = line.split_once('{') else {
        let (name, value) = line.split_once(' ')?;
        return Some((name, Vec::new(), value));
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
    Some((name, labels, &rest[1..]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::slow::{self, Slow};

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
        .unwrap()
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
        let (found, refused) = locate(&proxy("127.0.0.1:9090"), system).unwrap();
        assert_eq!(refused, 0);
        let addr = "127.0.0.1:9090".parse().unwrap();
        assert_eq!(found, [("pod 127.0.0.1".to_owned(), addr)]);
        assert!(locate(&proxy("name.invalid:9090"), system).is_err());
    }

    #[test]
    fn broken_lines_are_skipped_in_a_series_that_is_not_read() {
        let good = "arkgate_policy_info{version=\"1-a\"} 1\n";
        for line in ["", "x", "x{", "x{a=\"b", "x{a=\"b\"} y", "x{a} 1"] {
            let value = sample(line).and_then(|found| count(found.2));
            assert!(value.is_none(), "{line}");
            let page = format!("{good}{line}\n");
            assert_eq!(parse(&page).unwrap().version, "1-a", "{line}");
            // The same mistake in a series that is read.
            if line.starts_with('x') {
                let read = line.replacen('x', "arkgate_decisions_total", 1);
                assert!(parse(&format!("{good}{read}\n")).is_none(), "{read}");
            }
        }
    }

    #[test]
    fn the_series_that_are_read_hold_whole_numbers_and_the_others_anything() {
        let decisions = |value: &str| {
            let labels = "decision=\"allow\",reason=\"NONE\",route=\"a\"";
            parse(&format!("arkgate_decisions_total{{{labels}}} {value}\n"))
        };
        let sum = |counters: Counters| counters.groups.values().sum::<u64>();
        // A whole number, also with an exponent, and a time stamp after it.
        for (value, expected) in [
            ("7", 7),
            ("7.0", 7),
            ("7e2", 700),
            ("0", 0),
            ("7 1700000000000", 7),
            ("7 -1", 7),
            ("7  1700000000000 ", 7),
        ] {
            assert_eq!(decisions(value).map(sum), Some(expected), "{value}");
        }
        // A fraction, a text, nothing, and more than a time stamp.
        for value in [
            "7.5", "0.1", "1e-3", "seven", "", " ", "7 x", "7 1.5", "7 1 2", "0x7", "7,0",
        ] {
            assert!(decisions(value).is_none(), "{value:?}");
            for series in [
                "arkgate_engine_seconds_bucket{le=\"1\"}",
                "arkgate_reload_total{result=\"failure\"}",
                "arkgate_reload_total{result=\"success\"}",
                "arkgate_policy_info{version=\"1-a\"}",
                "process_start_time_seconds",
            ] {
                let page = format!("arkgate_policy_info{{version=\"1-a\"}} 1\n{series} {value}\n");
                assert!(parse(&page).is_none(), "{series} {value:?}");
            }
        }
        // A series that is not read is not checked.
        let good = "arkgate_policy_info{version=\"1-a\"} 1\n";
        for other in [
            "arkgate_engine_seconds_sum 0.5",
            "arkgate_request_seconds_sum 1e300",
            "arkgate_store_up NaN",
            "arkgate_limit_evictions -1",
            "go_goroutines 7.5",
            "arkgate_decisions_totals{route=\"a\"} 1e300",
        ] {
            let counters = parse(&format!("{good}{other}\n")).unwrap();
            assert_eq!(counters.version, "1-a", "{other}");
            // And it does not make a page the page of a proxy.
            assert!(parse(&format!("{other}\n")).is_none(), "{other}");
        }
        assert!(parse("process_start_time_seconds 1700000000\n").is_none());
    }

    /// The series that the admin server reads, as the renderer of the proxy
    /// writes them. A test of the proxy fails when its output for them
    /// changes, so that this file is written again and read here.
    #[test]
    fn the_page_of_a_proxy_is_read() {
        let page = include_str!("../../arkgate-proxy/tests/fixtures/metrics-read.txt");
        let counters = parse(page).unwrap();
        let group = |route: &str, reason: &str, decision: &str| {
            let key = (route.to_owned(), reason.to_owned(), decision.to_owned());
            counters.groups.get(&key).copied()
        };
        // One group for both modes of a route.
        assert_eq!(group("a", "NONE", "allow"), Some(5));
        assert_eq!(group("a", "R\"1", "block"), Some(3));
        assert_eq!(group("", "NONE", "allow"), Some(1));
        assert_eq!(counters.groups.len(), 3);
        let buckets: Vec<u64> = counters.engine.iter().map(|bucket| bucket.1).collect();
        assert_eq!(buckets, [0, 1, 3, 3, 4, 4, 4]);
        assert!(counters.engine.last().unwrap().0.is_infinite());
        assert_eq!(counters.reload_failures, 2);
        assert_eq!(counters.version, "7-abc");
        assert!(!counters.recovered);
        assert_eq!(counters.started, Some(1_700_000_000));
        // Every line of the file is one that is read.
        for line in page.lines() {
            let name = line.split(['{', ' ']).next().unwrap();
            assert!(READ.contains(&name), "{line}");
            assert!(
                sample(line).and_then(|found| count(found.2)).is_some(),
                "{line}"
            );
        }
    }

    fn found(name: &str, answer: &[&str]) -> (Vec<String>, usize) {
        let proxy = Proxy {
            name: "pod".into(),
            metrics: None,
            find: Some(name.into()),
        };
        let answer: Vec<SocketAddr> = answer.iter().map(|a| a.parse().unwrap()).collect();
        let (targets, refused) = locate(&proxy, |asked| {
            assert_eq!(asked, name);
            Ok(answer.clone())
        })
        .unwrap();
        (targets.iter().map(|t| t.1.to_string()).collect(), refused)
    }

    #[test]
    fn an_address_behind_a_service_name_is_inside_the_organisation() {
        let (kept, refused) = found(
            "metrics.waf.svc:9090",
            &[
                "10.1.2.3:9090",
                "10.1.2.3:9090",
                "172.16.0.9:9090",
                "192.168.1.1:9090",
                "[fd00::7]:9090",
                "127.0.0.1:9090",
                // The range of carrier NAT, from its first to its last
                // address.
                "100.64.0.0:9090",
                "100.127.255.255:9090",
                // What a `metrics` address in the file may not be either.
                "100.63.255.255:9090",
                "100.128.0.0:9090",
                "100.100.100.200:9090",
                "169.254.169.254:9090",
                "[fe80::1]:9090",
                "8.8.8.8:9090",
                "[2606:4700::1111]:9090",
                "[::ffff:10.1.2.3]:9090",
                "[64:ff9b::a01:203]:9090",
                "0.0.0.0:9090",
                "224.0.0.1:9090",
            ],
        );
        let expected = [
            "10.1.2.3:9090",
            "100.64.0.0:9090",
            "100.127.255.255:9090",
            "127.0.0.1:9090",
            "172.16.0.9:9090",
            "192.168.1.1:9090",
            "[fd00::7]:9090",
        ];
        assert_eq!(kept, expected);
        assert_eq!(refused, 11);
        // The rule is the one of the file.
        for address in [
            "10.1.2.3:9090",
            "100.64.0.0:9090",
            "100.127.255.255:9090",
            "100.63.255.255:9090",
            "100.128.0.0:9090",
            "100.100.100.200:9090",
            "169.254.169.254:9090",
            "8.8.8.8:9090",
            "[fd00::7]:9090",
        ] {
            let literal = Proxy {
                name: "a".into(),
                metrics: Some(address.parse().unwrap()),
                find: None,
            };
            let behind = found("name:9090", &[address]).0.len() == 1;
            assert_eq!(literal.is_valid(), behind, "{address}");
            let kept = expected.contains(&address);
            assert_eq!(behind, kept, "{address}");
        }
        // Many addresses are cut after the refused ones are out.
        let many: Vec<String> = (0..300)
            .map(|n| format!("10.0.{}.{}:9090", n / 250, n % 250))
            .collect();
        let mut answer: Vec<&str> = many.iter().map(String::as_str).collect();
        answer.insert(0, "1.1.1.1:9090");
        let (kept, refused) = found("name:9090", &answer);
        assert_eq!((kept.len(), refused), (MAX_FOUND, 1));
        let fleet = fleet(&["a"]);
        fleet.refuse(2);
        fleet.refuse(3);
        assert_eq!(fleet.refused(), 5);
    }

    #[test]
    fn a_round_ends_in_time_and_begins_no_turn_that_it_cannot_hold() {
        let targets: Vec<usize> = (0..200).collect();
        let (total, each) = (Duration::from_millis(300), Duration::from_millis(60));
        // Every target is dead and uses all the time of its turn.
        let mut seen = Vec::new();
        let start = Instant::now();
        let asked = round(&targets, total, each, |target| {
            // No turn begins with less than its whole time.
            assert!(start.elapsed() + each <= total);
            seen.push(*target);
            std::thread::sleep(each);
        });
        let took = start.elapsed();
        assert!(took < total + Duration::from_secs(2), "{took:?}");
        assert!((3..=4).contains(&asked), "{asked}");
        assert_eq!(seen, (0..asked).collect::<Vec<_>>());
        // Targets that answer at once all have their turn, in the order of
        // the list.
        let mut order = Vec::new();
        let asked = round(&targets, total, each, |target| order.push(*target));
        assert_eq!(asked, 200);
        assert_eq!(order, targets);
        assert_eq!(round(&[] as &[usize], total, each, |_| ()), 0);
        // A round that is shorter than one turn asks nobody.
        assert_eq!(round(&targets, each / 2, each, |_| ()), 0);
        // The turns of a round when every target uses its time, and the
        // age that a state may have with so many replicas.
        assert_eq!(LIMITS.turns(), 3);
        assert_eq!(LIMITS.stale(1), Duration::from_secs(30));
        assert_eq!(LIMITS.stale(50), Duration::from_secs(270));
        assert_eq!(LIMITS.stale(200), Duration::from_secs(1020));
    }

    /// A proxy for the tests of a round. It answers both pages, each after
    /// `wait`, and tells how often it was asked for its counters.
    fn replica(wait: Duration) -> (SocketAddr, Arc<std::sync::atomic::AtomicUsize>) {
        use std::sync::atomic::Ordering;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let asked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = asked.clone();
        std::thread::spawn(move || {
            for mut socket in listener.incoming().flatten() {
                let mut seen = Vec::new();
                let mut byte = [0; 1];
                while !seen.ends_with(b"\r\n\r\n") && socket.read(&mut byte).is_ok_and(|n| n == 1) {
                    seen.push(byte[0]);
                }
                std::thread::sleep(wait);
                let body = if seen.starts_with(b"GET /events") {
                    "[]".to_owned()
                } else {
                    count.fetch_add(1, Ordering::SeqCst);
                    "arkgate_policy_info{version=\"1-a\"} 1\n".to_owned()
                };
                let _ = write!(socket, "HTTP/1.1 200 OK\r\n\r\n{body}");
            }
        });
        (addr, asked)
    }

    /// The lines of a process file for replicas at these addresses.
    fn lines(replicas: &[SocketAddr]) -> Vec<Proxy> {
        let line = |(at, addr): (usize, &SocketAddr)| Proxy {
            name: format!("p{at}"),
            metrics: Some(*addr),
            find: None,
        };
        replicas.iter().enumerate().map(line).collect()
    }

    fn nobody(_: &str) -> std::io::Result<Vec<SocketAddr>> {
        Err(std::io::ErrorKind::NotFound.into())
    }

    /// How often each of these replicas was asked for its counters.
    type Asked = Vec<Arc<std::sync::atomic::AtomicUsize>>;

    fn counts(asked: &Asked) -> Vec<usize> {
        let load = |one: &Arc<std::sync::atomic::AtomicUsize>| {
            one.load(std::sync::atomic::Ordering::SeqCst)
        };
        asked.iter().map(load).collect()
    }

    /// Replicas in the order in which a lookup lists them.
    fn replicas(count: usize, wait: Duration) -> (Vec<SocketAddr>, Asked) {
        let mut all: Vec<_> = (0..count).map(|_| replica(wait)).collect();
        all.sort_by_key(|one| one.0);
        all.into_iter().unzip()
    }

    fn found_line() -> Vec<Proxy> {
        vec![Proxy {
            name: "pod".into(),
            metrics: None,
            find: Some("pods:9090".into()),
        }]
    }

    #[test]
    fn a_replica_that_answers_within_its_time_is_never_recorded_as_silent() {
        // Eight replicas need 300 ms each of the 600 ms that one may take,
        // and a round has 2 s. After five of them less than a whole turn
        // is left, so the sixth waits for the next round.
        let wait = Duration::from_millis(150);
        let limits = Limits {
            round: Duration::from_secs(2),
            each: Duration::from_millis(600),
            connect: Duration::from_millis(300),
            every: Duration::from_secs(5),
        };
        let replicas: Vec<_> = (0..8).map(|_| replica(wait).0).collect();
        let proxies = lines(&replicas);
        let dir = tempfile::tempdir().unwrap();
        let history = History::open(dir.path(), 1).unwrap();
        let fleet = Fleet::new(&proxies);
        let mut rounds = Rounds::default();
        let mut asked = 0;
        for pass in 1..=3 {
            let now = fleet.pass(&proxies, &mut rounds, &nobody, limits, &history, &None);
            assert!((3..=5).contains(&now), "{now}");
            asked += now;
            // Who was asked answers, and who was not asked yet is not
            // recorded as failed: the state is the one of the start.
            for (at, replica) in fleet.replicas().iter().enumerate() {
                assert_eq!(replica.up, at < asked, "pass {pass}, replica {at}");
                assert_eq!(replica.seen > 0, at < asked, "pass {pass}, replica {at}");
            }
        }
        assert!(asked >= 9, "{asked}");
    }

    #[test]
    fn a_replica_whose_turn_did_not_come_keeps_its_state_and_goes_first() {
        let fast = Duration::ZERO;
        let limits = Limits {
            round: Duration::from_millis(1200),
            each: Duration::from_millis(800),
            connect: Duration::from_millis(300),
            every: Duration::from_secs(5),
        };
        let ((a, asked_a), (c, asked_c)) = (replica(fast), replica(fast));
        // The second replica uses 500 ms of the round, so the third has no
        // whole turn left in it.
        let (b, asked_b) = replica(Duration::from_millis(250));
        let asked = vec![asked_a, asked_b, asked_c];
        let proxies = lines(&[a, b, c]);
        let dir = tempfile::tempdir().unwrap();
        let history = History::open(dir.path(), 1).unwrap();
        let fleet = Fleet::new(&proxies);
        let up = |fleet: &Fleet| -> Vec<bool> { fleet.replicas().iter().map(|r| r.up).collect() };
        // Everybody answers in a round that is long enough.
        let mut rounds = Rounds::default();
        let long = Limits {
            round: Duration::from_secs(5),
            ..limits
        };
        assert_eq!(
            fleet.pass(&proxies, &mut rounds, &nobody, long, &history, &None),
            3
        );
        assert_eq!(up(&fleet), [true, true, true]);
        let seen = fleet.replicas()[2].seen;
        // In the short round the third is not asked. It stays up.
        assert_eq!(
            fleet.pass(&proxies, &mut rounds, &nobody, limits, &history, &None),
            2
        );
        assert_eq!(counts(&asked), [2, 2, 1]);
        assert_eq!(up(&fleet), [true, true, true]);
        assert_eq!(fleet.replicas()[2].seen, seen);
        // It has the first turn of the next round. The quick one follows,
        // and the slow one is the last and still has a whole turn.
        assert_eq!(
            fleet.pass(&proxies, &mut rounds, &nobody, limits, &history, &None),
            3
        );
        assert_eq!(counts(&asked), [3, 3, 2]);
        assert_eq!(rounds.asked[&(2, c)] + 1, rounds.asked[&(0, a)]);
        assert_eq!(rounds.asked[&(0, a)] + 1, rounds.asked[&(1, b)]);
        assert_eq!(up(&fleet), [true, true, true]);
    }

    #[test]
    fn every_replica_has_its_turn_when_the_answer_of_a_lookup_changes() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        // Seven replicas, of which three fit into a round. The first one
        // is in every second answer only, so the places of the others in
        // the list change from round to round.
        let limits = Limits {
            round: Duration::from_millis(450),
            each: Duration::from_millis(200),
            connect: Duration::from_millis(150),
            every: Duration::from_secs(5),
        };
        let (addrs, asked) = replicas(7, Duration::from_millis(50));
        let proxies = found_line();
        let dir = tempfile::tempdir().unwrap();
        let history = History::open(dir.path(), 1).unwrap();
        let fleet = Fleet::new(&proxies);
        let mut rounds = Rounds::default();
        let calls = AtomicUsize::new(0);
        let lookup = |_: &str| {
            let whole = calls.fetch_add(1, Ordering::SeqCst).is_multiple_of(2);
            Ok(addrs[usize::from(!whole)..].to_vec())
        };
        let mut turns = 0;
        for _ in 0..10 {
            let before = counts(&asked);
            let now = fleet.pass(&proxies, &mut rounds, &lookup, limits, &history, &None);
            assert!((2..=3).contains(&now), "{now}");
            turns += now;
            // Nobody is asked twice in a round, and what is remembered is
            // no more than the list.
            let grown = counts(&asked)
                .iter()
                .zip(&before)
                .filter(|(a, b)| a > b)
                .count();
            assert_eq!(grown, now);
            assert!(rounds.asked.len() <= 7);
        }
        // Six replicas are in every answer and share the turns evenly.
        let each = counts(&asked);
        let least = (turns - each[0]) / 6;
        for (at, count) in each.iter().enumerate().skip(1) {
            assert!(
                *count >= least && *count <= least + 1,
                "replica {at}: {each:?}"
            );
            assert!(*count >= 2, "replica {at}: {each:?}");
        }
    }

    #[test]
    fn a_list_that_shrinks_and_grows_gives_the_new_replicas_the_first_turns() {
        let limits = Limits {
            round: Duration::from_millis(450),
            each: Duration::from_millis(200),
            connect: Duration::from_millis(150),
            every: Duration::from_secs(5),
        };
        let (addrs, asked) = replicas(6, Duration::from_millis(50));
        let proxies = found_line();
        let dir = tempfile::tempdir().unwrap();
        let history = History::open(dir.path(), 1).unwrap();
        let fleet = Fleet::new(&proxies);
        let mut rounds = Rounds::default();
        let listed = std::cell::Cell::new(5);
        let lookup = |_: &str| Ok(addrs[..listed.get()].to_vec());
        let mut pass = || fleet.pass(&proxies, &mut rounds, &lookup, limits, &history, &None);
        // Five replicas, then two, then six.
        for _ in 0..3 {
            pass();
        }
        listed.set(2);
        for _ in 0..3 {
            pass();
        }
        let before = counts(&asked);
        assert_eq!(fleet.replicas().len(), 2);
        listed.set(6);
        let mut turns = pass();
        assert_eq!(fleet.replicas().len(), 6);
        // The ones that came back and the new one are asked before the two
        // that stayed.
        let after = counts(&asked);
        assert_eq!(after[..2], before[..2]);
        turns += pass();
        let after = counts(&asked);
        assert!(turns >= 4, "{turns}");
        for at in 2..6 {
            assert_eq!(after[at], before[at] + 1, "replica {at}");
        }
        drop(pass);
        // All six are remembered: the two that stayed from their turns
        // before, and the four others from the turn that each had now. How
        // many turns two rounds hold depends on the machine, from four on.
        assert_eq!(rounds.asked.len(), 6);
        // Nothing is remembered of a replica that left the list.
        listed.set(1);
        fleet.pass(&proxies, &mut rounds, &lookup, limits, &history, &None);
        assert_eq!(rounds.asked.len(), 1);
    }

    #[test]
    fn a_replica_that_uses_its_whole_time_does_not_push_the_others_out() {
        let limits = Limits {
            round: Duration::from_millis(450),
            each: Duration::from_millis(200),
            connect: Duration::from_millis(150),
            every: Duration::from_secs(5),
        };
        // The first replica never answers within a turn.
        let (silent, _) = replica(Duration::from_secs(1));
        let (quick, asked) = replicas(3, Duration::ZERO);
        let all: Vec<SocketAddr> = [silent].into_iter().chain(quick).collect();
        let proxies = lines(&all);
        let dir = tempfile::tempdir().unwrap();
        let history = History::open(dir.path(), 1).unwrap();
        let fleet = Fleet::new(&proxies);
        let mut rounds = Rounds::default();
        for _ in 0..6 {
            fleet.pass(&proxies, &mut rounds, &nobody, limits, &history, &None);
        }
        let each = counts(&asked);
        assert!(each.iter().all(|count| *count >= 4), "{each:?}");
        let up: Vec<bool> = fleet.replicas().iter().map(|r| r.up).collect();
        assert_eq!(up, [false, true, true, true]);
    }

    #[test]
    fn what_a_replica_said_counts_for_a_limited_time() {
        let asks = Limits {
            round: Duration::from_secs(2),
            each: Duration::from_millis(500),
            connect: Duration::from_millis(300),
            every: Duration::ZERO,
        };
        // A round that is shorter than a turn asks nobody. Two replicas
        // have one turn each in two such rounds, and one round more is
        // allowed: 3 rounds of 500 ms.
        let waits = Limits {
            round: Duration::from_millis(50),
            every: Duration::from_millis(450),
            ..asks
        };
        assert_eq!(waits.turns(), 1);
        assert_eq!(waits.stale(2), Duration::from_millis(1500));
        let (addrs, asked) = replicas(2, Duration::ZERO);
        let proxies = lines(&addrs);
        let dir = tempfile::tempdir().unwrap();
        let history = History::open(dir.path(), 1).unwrap();
        let fleet = Fleet::new(&proxies);
        let mut rounds = Rounds::default();
        let up = |fleet: &Fleet| -> Vec<bool> { fleet.replicas().iter().map(|r| r.up).collect() };
        let start = Instant::now();
        assert_eq!(
            fleet.pass(&proxies, &mut rounds, &nobody, asks, &history, &None),
            2
        );
        assert_eq!(
            fleet.pass(&proxies, &mut rounds, &nobody, waits, &history, &None),
            0
        );
        // Not asked, and still what they said.
        if start.elapsed() < Duration::from_millis(1400) {
            assert_eq!(up(&fleet), [true, true]);
        }
        std::thread::sleep(Duration::from_millis(1600));
        fleet.pass(&proxies, &mut rounds, &nobody, waits, &history, &None);
        assert_eq!(up(&fleet), [false, false]);
        assert_eq!(counts(&asked), [1, 1]);
        // The next answer counts again.
        fleet.pass(&proxies, &mut rounds, &nobody, asks, &history, &None);
        assert_eq!(up(&fleet), [true, true]);
    }

    #[test]
    fn all_lines_together_have_no_more_replicas_than_one_name() {
        let line = |name: &str| Proxy {
            name: name.into(),
            metrics: None,
            find: Some(format!("{name}:9090")),
        };
        let proxies = vec![line("a"), line("b"), line("c")];
        let lookup = |name: &str| {
            let net = if name.starts_with('a') { 1 } else { 2 };
            let at = |n: u8| SocketAddr::from(([10, net, 0, n], 9090));
            Ok((1..=150).map(at).collect())
        };
        let dir = tempfile::tempdir().unwrap();
        let history = History::open(dir.path(), 1).unwrap();
        let fleet = Fleet::new(&proxies);
        let mut rounds = Rounds::default();
        // A round without time, so that nobody is asked.
        let limits = Limits {
            round: Duration::ZERO,
            ..LIMITS
        };
        fleet.pass(&proxies, &mut rounds, &lookup, limits, &history, &None);
        let lens: Vec<usize> = rounds.found.iter().map(Vec::len).collect();
        assert_eq!(lens, [150, 50, 0]);
        assert!(rounds.crowded);
        // The line without a replica shows as one proxy that does not
        // answer.
        assert_eq!(fleet.replicas().len(), MAX_FOUND + 1);
    }

    #[test]
    fn a_turn_ends_at_its_limit_and_the_next_replica_is_read() {
        let limits = Limits {
            round: Duration::from_secs(3),
            each: Duration::from_millis(500),
            connect: Duration::from_millis(300),
            every: Duration::from_secs(5),
        };
        // The first replica needs four times the time of a turn.
        let (slow, _) = replica(Duration::from_secs(1));
        let (quick, _) = replica(Duration::ZERO);
        let proxies = lines(&[slow, quick]);
        let dir = tempfile::tempdir().unwrap();
        let history = History::open(dir.path(), 1).unwrap();
        let fleet = Fleet::new(&proxies);
        let start = Instant::now();
        let asked = fleet.pass(
            &proxies,
            &mut Rounds::default(),
            &nobody,
            limits,
            &history,
            &None,
        );
        let took = start.elapsed();
        assert_eq!(asked, 2);
        assert!(took >= limits.each, "{took:?}");
        assert!(took < limits.each + Duration::from_secs(1), "{took:?}");
        let up: Vec<bool> = fleet.replicas().iter().map(|r| r.up).collect();
        assert_eq!(up, [false, true]);
    }

    /// A replica that turns slow holds the thread until the deadline of
    /// that replica and no longer.
    fn held(slow: Slow) {
        let head = format!("HTTP/1.1 200 OK\r\n{}\r\n", slow::padding());
        let peer = slow::peer(None, slow, &head, &slow::large());
        let addr = SocketAddr::from(([127, 0, 0, 1], peer.port));
        let start = Instant::now();
        let limits = Limits {
            each: slow::TOTAL,
            ..LIMITS
        };
        let (events, answer) = ask(addr, limits);
        peer.held(start.elapsed());
        assert!(events.is_none() && answer.is_none());
    }

    #[test]
    fn a_silent_replica_ends_at_the_deadline() {
        held(Slow::Silent);
    }

    #[test]
    fn a_slow_head_ends_at_the_deadline() {
        held(Slow::Head);
    }

    #[test]
    fn a_slow_body_ends_at_the_deadline() {
        held(Slow::Body);
    }

    /// What `ask` takes from a peer that serves this body for both pages.
    fn asked(head: &str, body: &[u8]) -> (Option<Vec<Value>>, Option<Counters>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (head, body) = (head.to_owned(), body.to_vec());
        std::thread::spawn(move || {
            for mut socket in listener.incoming().flatten().take(2) {
                let mut seen = Vec::new();
                let mut byte = [0; 1];
                while !seen.ends_with(b"\r\n\r\n") && socket.read(&mut byte).is_ok_and(|n| n == 1) {
                    seen.push(byte[0]);
                }
                let _ = socket.write_all(head.as_bytes());
                let _ = socket.write_all(&body);
            }
        });
        ask(addr, LIMITS)
    }

    #[test]
    fn one_page_gives_no_more_events_than_a_proxy_serves() {
        let event = |n: usize| {
            let decision = if n.is_multiple_of(3) {
                "allow"
            } else {
                "block"
            };
            format!(r#"{{"timestamp":1,"request_id":{n},"decision":"{decision}"}}"#)
        };
        let all: Vec<String> = (0..60_000).map(event).collect();
        let body = format!("[{}]", all.join(","));
        assert!(body.len() < MAX_PAGE);
        let (events, _) = asked("HTTP/1.1 200 OK\r\n\r\n", body.as_bytes());
        let events = events.unwrap();
        assert_eq!(events.len(), 2 * MAX_EVENTS);
        let allowed = events.iter().filter(|e| e["decision"] == "allow").count();
        assert_eq!(allowed, MAX_EVENTS);
        // The first ones of the page are the ones that stay.
        assert_eq!(events[0]["request_id"], 0);
        assert_eq!(events[1]["request_id"], 1);
        // A page of the size that a proxy serves is taken whole.
        let whole: Vec<Value> = (0..2 * MAX_EVENTS)
            .map(|n| {
                let decision = if n.is_multiple_of(2) {
                    "allow"
                } else {
                    "block"
                };
                serde_json::json!({"request_id": n, "decision": decision})
            })
            .collect();
        assert_eq!(page(whole.clone()), whole);
    }

    #[test]
    fn a_page_with_a_number_that_no_proxy_counted_is_not_taken() {
        let good = "arkgate_decisions_total{decision=\"allow\",reason=\"NONE\",route=\"a\"} 7\n";
        assert!(parse(good).is_some());
        // The largest number that is taken, and the first that is not.
        let line = |value: &str| format!("arkgate_reload_total{{result=\"failure\"}} {value}\n");
        assert_eq!(
            parse(&line("9007199254740992")).unwrap().reload_failures,
            1 << 53
        );
        for value in [
            "9007199254740994",
            "1e300",
            "18446744073709551615",
            "+Inf",
            "NaN",
            "-1",
        ] {
            assert!(parse(&line(value)).is_none(), "{value}");
            let decisions = good.replace(" 7\n", &format!(" {value}\n"));
            assert!(parse(&decisions).is_none(), "{value}");
            let bucket = format!("{good}arkgate_engine_seconds_bucket{{le=\"1\"}} {value}\n");
            assert!(parse(&bucket).is_none(), "{value}");
            let started = format!("{good}process_start_time_seconds {value}\n");
            assert!(parse(&started).is_none(), "{value}");
        }
        // Series of one group whose sum is too large.
        let twice = good.replace(" 7\n", " 9007199254740000\n").repeat(2);
        assert!(parse(&twice).is_none());
        // A page of 1.5 MB with such numbers leaves the proxy as not
        // answering and adds nothing to the counts.
        let mut body = String::new();
        let mut series = 0;
        while body.len() < 1_500_000 {
            body += &format!(
                "arkgate_decisions_total{{decision=\"block\",reason=\"R\",route=\"r{series}\"}} 1e308\n"
            );
            series += 1;
        }
        let (_, answer) = asked("HTTP/1.1 200 OK\r\n\r\n", body.as_bytes());
        assert!(answer.is_none());
        let fleet = fleet(&["a"]);
        fleet.record("a", Some(metrics(1, 0, "1-a")), None, &|_, _| false, 60);
        fleet.record("a", answer, None, &|_, _| false, 65);
        let overview = fleet.overview(70);
        assert!(!overview.replicas[0].up);
        assert_eq!(overview.points.iter().map(|p| p.total).sum::<u64>(), 0);
    }

    #[test]
    fn an_answer_of_another_service_is_not_a_proxy() {
        // A chunked answer with status 200, as a web server gives it.
        let head =
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nTransfer-Encoding: chunked\r\n\r\n";
        let (events, answer) = asked(head, b"1a\r\n<html><body>hello</body>\r\n0\r\n\r\n");
        assert!(events.is_none() && answer.is_none());
        // Metrics of another program, and an empty page.
        for body in [
            "# HELP up x\nup 1\nprocess_start_time_seconds 1700000000\nhttp_requests_total{code=\"200\"} 5\n",
            "",
            "[]",
        ] {
            let (_, answer) = asked("HTTP/1.1 200 OK\r\n\r\n", body.as_bytes());
            assert!(answer.is_none(), "{body:?}");
        }
        // The page of a proxy that has not counted a request yet.
        let fresh =
            "arkgate_reload_total{result=\"startup\"} 1\narkgate_policy_info{version=\"1-a\"} 1\n";
        let (_, answer) = asked("HTTP/1.1 200 OK\r\n\r\n", fresh.as_bytes());
        assert_eq!(answer.unwrap().version, "1-a");
    }

    #[test]
    fn an_answer_is_read_up_to_its_limit() {
        let head = "HTTP/1.1 200 OK\r\n\r\n";
        let body = vec![b'a'; 1000];
        let get = |most: usize| {
            let peer = slow::peer(None, Slow::Never, head, &body);
            let addr = SocketAddr::from(([127, 0, 0, 1], peer.port));
            fetch(&Deadline::new(slow::TOTAL), addr, "/metrics", most, CONNECT)
        };
        assert_eq!(get(head.len() + 1000).unwrap().len(), 1000);
        assert!(get(head.len() + 999).is_err());
    }
}
