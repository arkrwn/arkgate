//! The domains of the active policy, read only. A domain is the set of routes
//! with the same `host`. Nothing is stored for it: the routes come from the
//! policy and the numbers of the last 24 hours come from the history. A
//! change is written as policy text by the web page and goes through a
//! proposal like every other change.
use super::{Answer, Api, Held, MAX_SEARCHES, Reply};
use crate::history::{Answer as Counted, Query};
use crate::now;
use arkgate_config::model::{FailPolicy, Mode, Policy, Route};
use serde_json::{Value, json};
use std::collections::BTreeMap;

/// Domains in one answer. A policy has far fewer.
const MAX_DOMAINS: usize = 500;
/// Routes shown for one domain.
const MAX_ROUTES: usize = 200;
/// The longest host name.
const MAX_NAME: usize = 253;
/// What the path of the request calls the routes that have no host.
pub(crate) const ANY: &str = "_any";
const DAY: u64 = 86_400;
/// A filter takes at most 50 values.
const MAX_VALUES: usize = 50;
const BLOCKING: [&str; 3] = ["block", "respond", "divert"];

/// The name as the compiler keeps it: lower case, no dot at its end.
fn normal(host: &str) -> String {
    let host = host.to_ascii_lowercase();
    host.strip_suffix('.').map(str::to_owned).unwrap_or(host)
}

/// Whether a name in a path can be looked up at all. It is checked before
/// anything is read, and it is a stricter form than the compiler needs.
pub(crate) fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME
        && name
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'-' | b'_'))
}

/// The key of a domain in the API: its host, or `_any` without one. A host
/// that is written `_any` cannot be told from the key, so it gets another one.
fn key(host: Option<&str>) -> String {
    match host {
        Some(host) if host == ANY => format!("{ANY}-host"),
        Some(host) => host.to_owned(),
        None => ANY.to_owned(),
    }
}

fn mode(mode: Mode) -> &'static str {
    match mode {
        Mode::Enforce => "enforce",
        Mode::Shadow => "shadow",
    }
}

/// What CRS does on a route, and where the setting comes from.
fn crs(policy: &Policy, route: &Route) -> (&'static str, &'static str) {
    if let Some(own) = &route.crs {
        return (mode(own.mode), "route");
    }
    if route.crs_off {
        return ("off", "route");
    }
    match (&policy.crs, &policy.crs_default) {
        (Some(_), Some(all)) => (mode(all.mode), "policy"),
        _ => ("off", "none"),
    }
}

/// What a route holds beyond its match, as names for a person.
fn features(route: &Route) -> Vec<&'static str> {
    let mut found = Vec::new();
    for (name, on) in [
        ("body", route.body.is_some()),
        ("cors", route.cors.is_some()),
        ("rewrite", route.rewrite.is_some()),
        ("transform-response", route.transform_response.is_some()),
        ("cache-response", route.cache_response.is_some()),
        ("aggregate-response", route.aggregate_response.is_some()),
        ("ws-message", route.ws_message.is_some()),
        ("behavior", route.behavior.is_some()),
    ] {
        if on {
            found.push(name);
        }
    }
    found
}

/// The flows that have a step on a route, with the mode of each.
fn flows_on<'a>(policy: &'a Policy, route: &str) -> Vec<(&'a str, Mode)> {
    policy
        .flows
        .iter()
        .filter(|flow| flow.steps.iter().any(|step| step.route == route))
        .map(|flow| (flow.id.as_str(), flow.mode))
        .collect()
}

/// How many things of each mode protect a route.
#[derive(Default, Clone, Copy)]
struct Guard {
    enforce: u32,
    shadow: u32,
}

impl Guard {
    fn add(&mut self, mode: Mode) {
        match mode {
            Mode::Enforce => self.enforce += 1,
            Mode::Shadow => self.shadow += 1,
        }
    }
    fn status(self) -> &'static str {
        if self.enforce > 0 {
            "enforcing"
        } else if self.shadow > 0 {
            "observing"
        } else {
            "none"
        }
    }
}

fn guard_of(policy: &Policy, route: &Route) -> Guard {
    let mut guard = Guard::default();
    for rule in &route.rules {
        guard.add(rule.mode);
    }
    for limit in &route.rate_limits {
        guard.add(limit.mode);
    }
    match crs(policy, route).0 {
        "enforce" => guard.add(Mode::Enforce),
        "shadow" => guard.add(Mode::Shadow),
        _ => (),
    }
    for (_, flow) in flows_on(policy, &route.id) {
        guard.add(flow);
    }
    guard
}

fn route_json(policy: &Policy, route: &Route) -> Value {
    let (state, source) = crs(policy, route);
    let guard = guard_of(policy, route);
    json!({
        "id": route.id,
        "methods": route.matcher.methods,
        "path": route.matcher.path,
        "path_prefix": route.matcher.path_prefix,
        "upstream": route.upstream,
        "on_engine_error": match route.on_engine_error {
            FailPolicy::FailOpen => "fail-open",
            FailPolicy::FailClosed => "fail-closed",
        },
        "crs": {"state": state, "source": source},
        "rules": route.rules.iter().map(|r| json!({"id": r.id, "mode": mode(r.mode)})).collect::<Vec<_>>(),
        "rate_limits": route.rate_limits.iter().map(|l| json!({
            "id": l.id, "mode": mode(l.mode), "limit": l.limit, "per": l.per, "burst": l.burst,
            "scope": match l.scope {
                arkgate_config::model::LimitScope::Local => "local",
                arkgate_config::model::LimitScope::Global => "global",
            },
        })).collect::<Vec<_>>(),
        "flows": flows_on(policy, &route.id).iter().map(|(id, m)| json!({"id": id, "mode": mode(*m)})).collect::<Vec<_>>(),
        "features": features(route),
        "status": guard.status(),
    })
}

/// The routes of the policy by host, in the order of the policy. The routes
/// without a host come under `None`.
fn grouped(policy: &Policy) -> BTreeMap<Option<String>, Vec<&Route>> {
    let mut groups: BTreeMap<Option<String>, Vec<&Route>> = BTreeMap::new();
    for route in &policy.routes {
        let host = route.matcher.host.as_deref().map(normal);
        groups.entry(host).or_default().push(route);
    }
    groups
}

/// One domain without the numbers of the history.
fn domain_json(policy: &Policy, host: &Option<String>, routes: &[&Route]) -> Value {
    let mut guard = Guard::default();
    for route in routes {
        let one = guard_of(policy, route);
        guard.enforce += one.enforce;
        guard.shadow += one.shadow;
    }
    // A rule of the whole policy applies to every request on every host.
    for rule in &policy.rules {
        guard.add(rule.mode);
    }
    let mut upstreams: Vec<&str> = routes.iter().map(|r| r.upstream.as_str()).collect();
    upstreams.sort_unstable();
    upstreams.dedup();
    let ids: Vec<&str> = routes.iter().map(|r| r.id.as_str()).collect();
    let flows: Vec<Value> = policy
        .flows
        .iter()
        .filter(|flow| flow.steps.iter().any(|s| ids.contains(&s.route.as_str())))
        .map(|flow| {
            let steps: Vec<&str> = flow
                .steps
                .iter()
                .filter(|s| ids.contains(&s.route.as_str()))
                .map(|s| s.id.as_str())
                .collect();
            json!({"id": flow.id, "mode": mode(flow.mode), "steps": steps})
        })
        .collect();
    let rules: usize = routes.iter().map(|r| r.rules.len()).sum();
    let limits: usize = routes.iter().map(|r| r.rate_limits.len()).sum();
    json!({
        "key": key(host.as_deref()),
        "name": host,
        "status": guard.status(),
        "protection": {"enforce": guard.enforce, "shadow": guard.shadow},
        "route_count": routes.len(),
        "routes": routes.iter().take(MAX_ROUTES).map(|r| route_json(policy, r)).collect::<Vec<_>>(),
        "routes_cut": routes.len() > MAX_ROUTES,
        "upstreams": upstreams,
        "flows": flows,
        "rules": rules,
        "rate_limits": limits,
        "last_day": Value::Null,
    })
}

/// The 24 hours as at most 24 sums.
fn trend(values: &[u64]) -> Vec<u64> {
    let size = values.len().min(24);
    let mut out = vec![0u64; size];
    for (at, value) in values.iter().enumerate() {
        out[at * size / values.len()] += value;
    }
    out
}

fn add_up(into: &mut Vec<u64>, values: &[u64]) {
    let one = trend(values);
    if into.len() < one.len() {
        into.resize(one.len(), 0);
    }
    for (at, value) in one.iter().enumerate() {
        into[at] += value;
    }
}

fn filter(field: &str, op: &str, values: &[String]) -> Value {
    json!({"field": field, "op": op, "values": values})
}

/// A flat copy of the fields of a request that the page shows.
fn pick(event: &Value) -> Value {
    let mut out = serde_json::Map::new();
    for name in [
        "timestamp",
        "method",
        "path",
        "status",
        "route",
        "decision",
        "reasons",
        "shadow_reasons",
        "client",
        "trace",
    ] {
        if let Some(value) = event.get(name) {
            out.insert(name.to_owned(), value.clone());
        }
    }
    Value::Object(out)
}

impl Api {
    /// One question to the history, from ClickHouse or from the files.
    fn history_ask(&self, query: Value) -> std::result::Result<Counted, String> {
        let query: Query = serde_json::from_value(query).map_err(|e| e.to_string())?;
        let plan = self.history.plan(&query, now())?;
        let from_clickhouse = if plan.needs_files() {
            None
        } else {
            self.ask_clickhouse(&plan)
        };
        match from_clickhouse {
            Some(answer) => Ok(answer),
            None => {
                let mut answer = self.history.read(&plan).map_err(|e| e.to_string())?;
                answer.degraded = self.reads.is_some();
                Ok(answer)
            }
        }
    }

    /// `GET /domains` and `GET /domains/<name>`.
    pub(super) fn domains(&self, name: Option<&str>) -> Answer {
        // The name is checked before anything is looked up.
        if let Some(name) = name
            && !valid_name(name)
        {
            return Err(Reply::error(422, "That is not a host name of a policy."));
        }
        let version = self.policies.active().map_err(Reply::from)?;
        let checked = self.policies.check(&version.text).map_err(Reply::from)?;
        let policy = &checked.policy;
        let groups = grouped(policy);
        let known: Vec<Value> = version
            .settings
            .as_ref()
            .map(|s| {
                s.upstreams
                    .iter()
                    .map(|u| json!({"name": u.name, "honeypot": u.honeypot}))
                    .collect()
            })
            .unwrap_or_default();
        let global = json!({
            "rules": policy.rules.len(),
            "crs_report": policy.crs.is_some(),
            "crs_default": policy.crs_default.as_ref().map(|c| mode(c.mode)),
        });
        let listeners = json!({
            "known": false,
            "note": "The admin server reads the policy and the history. It does not learn the listeners of the proxies, so it cannot say which listener modes serve a domain. On a listener in gateway mode the rules, rate limits and CRS of a policy do not run.",
        });
        let version_number = version.sequence;

        let Some(name) = name else {
            let mut domains: Vec<Value> = groups
                .iter()
                .take(MAX_DOMAINS)
                .map(|(host, routes)| domain_json(policy, host, routes))
                .collect();
            // The routes without a host come last.
            domains.sort_by_key(|d| d["name"].is_null());
            let stats = match Held::take(&self.searches, MAX_SEARCHES) {
                Some(_held) => self.list_stats(&groups, &mut domains),
                None => {
                    json!({"available": false, "note": "Busy. The numbers of the last 24 hours are left out. Try again in a moment."})
                }
            };
            let cut = groups.len() > MAX_DOMAINS;
            return Ok(Reply::new(
                200,
                json!({
                    "domains": domains, "version": version_number, "stats": stats,
                    "global": global, "listeners": listeners, "known_upstreams": known,
                    "cut": cut,
                }),
            ));
        };

        let host = match name {
            ANY => None,
            "_any-host" => Some(ANY.to_owned()),
            other => Some(other.to_owned()),
        };
        let Some(routes) = groups.get(&host) else {
            return Err(Reply::error(404, "Not found."));
        };
        let mut one = domain_json(policy, &host, routes);
        let stats = match Held::take(&self.searches, MAX_SEARCHES) {
            Some(_held) => self.one_stats(&host, routes, &mut one),
            None => {
                json!({"available": false, "note": "Busy. The numbers of the last 24 hours are left out. Try again in a moment."})
            }
        };
        Ok(Reply::new(
            200,
            json!({
                "domain": one, "version": version_number, "stats": stats,
                "global": global, "listeners": listeners, "known_upstreams": known,
            }),
        ))
    }

    /// The numbers of the last 24 hours for every domain of the list. A
    /// failure leaves the numbers out and says why.
    fn list_stats(
        &self,
        groups: &BTreeMap<Option<String>, Vec<&Route>>,
        domains: &mut [Value],
    ) -> Value {
        let hosts: Vec<String> = groups.keys().flatten().cloned().collect();
        let any: Vec<String> = groups
            .get(&None)
            .map(|routes| {
                routes
                    .iter()
                    .take(MAX_VALUES)
                    .map(|r| r.id.clone())
                    .collect()
            })
            .unwrap_or_default();
        let exact = hosts.len() <= MAX_VALUES;
        let named: Vec<String> = hosts.iter().take(MAX_VALUES).cloned().collect();
        let blocking: Vec<String> = BLOCKING.iter().map(|s| (*s).to_owned()).collect();
        let shadow = vec!["shadow".to_owned()];
        let ask = |extra: Vec<Value>| -> std::result::Result<Counted, String> {
            let mut filters = extra;
            if exact && !named.is_empty() {
                filters.push(filter("host", "is", &named));
            }
            self.history_ask(json!({"last": DAY, "group": "host", "filters": filters}))
        };
        let mut note: Option<String> = None;
        let mut window = (0, 0);
        let mut by_host = BTreeMap::new();
        if !hosts.is_empty() {
            let all = ask(vec![]);
            let blocked = ask(vec![filter("decision", "is", &blocking)]);
            let would = ask(vec![filter("decision", "is", &shadow)]);
            match (all, blocked, would) {
                (Ok(all), Ok(blocked), Ok(would)) => {
                    window = (all.from, all.to);
                    let rest = all.groups.iter().any(|s| s.name.is_none());
                    for series in &all.groups {
                        if let Some(host) = &series.name {
                            by_host.insert(host.clone(), (series.total, trend(&series.values)));
                        }
                    }
                    let sums = |answer: &Counted| -> BTreeMap<String, (u64, Vec<u64>)> {
                        answer
                            .groups
                            .iter()
                            .filter_map(|s| {
                                s.name
                                    .clone()
                                    .map(|name| (name, (s.total, trend(&s.values))))
                            })
                            .collect()
                    };
                    let (blocked, would) = (sums(&blocked), sums(&would));
                    for domain in domains.iter_mut() {
                        let Some(host) = domain["name"].as_str().map(str::to_owned) else {
                            continue;
                        };
                        let counted = !rest || by_host.contains_key(&host);
                        domain["last_day"] = if counted {
                            let (requests, line) = by_host.get(&host).cloned().unwrap_or_default();
                            let blocks = blocked.get(&host).cloned().unwrap_or_default();
                            json!({
                                "counted": true, "requests": requests,
                                "blocked": blocks.0, "would_block": would.get(&host).map_or(0, |w| w.0),
                                "trend": line, "blocked_trend": blocks.1,
                            })
                        } else {
                            json!({"counted": false})
                        };
                    }
                    if rest && !exact {
                        note = Some(
                            "Only the busiest hosts are counted. The others show no numbers."
                                .into(),
                        );
                    }
                }
                (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) => note = Some(e),
            }
        }
        if !any.is_empty() {
            let query = |extra: Vec<Value>| {
                let mut filters = vec![filter("route", "is", &any)];
                filters.extend(extra);
                self.history_ask(json!({"last": DAY, "filters": filters}))
            };
            match query(vec![]) {
                Ok(answer) => {
                    window = (answer.from, answer.to);
                    let mut line = Vec::new();
                    let (mut blocked, mut would) = (0, 0);
                    let mut blocked_line = Vec::new();
                    for series in &answer.decisions {
                        let name = series.name.as_deref().unwrap_or("");
                        add_up(&mut line, &series.values);
                        if BLOCKING.contains(&name) {
                            blocked += series.total;
                            add_up(&mut blocked_line, &series.values);
                        } else if name == "shadow" {
                            would += series.total;
                        }
                    }
                    if let Some(domain) = domains.iter_mut().find(|d| d["name"].is_null()) {
                        domain["last_day"] = json!({
                            "counted": true, "requests": answer.total, "blocked": blocked,
                            "would_block": would, "trend": line, "blocked_trend": blocked_line,
                        });
                    }
                }
                Err(e) => note = Some(e),
            }
        }
        json!({"available": note.is_none(), "note": note, "from": window.0, "to": window.1})
    }

    /// The numbers, the top reasons and the latest blocked requests of one domain.
    fn one_stats(&self, host: &Option<String>, routes: &[&Route], one: &mut Value) -> Value {
        let (field, wanted): (&str, Vec<String>) = match host {
            Some(host) => ("host", vec![host.clone()]),
            None => (
                "route",
                routes
                    .iter()
                    .take(MAX_VALUES)
                    .map(|r| r.id.clone())
                    .collect(),
            ),
        };
        let blocking: Vec<String> = BLOCKING.iter().map(|s| (*s).to_owned()).collect();
        let base = filter(field, "is", &wanted);
        let all = self.history_ask(json!({"last": DAY, "filters": [base]}));
        let latest = self.history_ask(json!({
            "last": DAY, "rows": 10, "filters": [base, filter("decision", "is", &blocking)],
        }));
        let (all, latest) = match (all, latest) {
            (Ok(all), Ok(latest)) => (all, latest),
            (Err(e), _) | (_, Err(e)) => {
                return json!({"available": false, "note": e});
            }
        };
        let (mut line, mut blocked_line) = (Vec::new(), Vec::new());
        let (mut blocked, mut would) = (0, 0);
        for series in &all.decisions {
            let name = series.name.as_deref().unwrap_or("");
            add_up(&mut line, &series.values);
            if BLOCKING.contains(&name) {
                blocked += series.total;
                add_up(&mut blocked_line, &series.values);
            } else if name == "shadow" {
                would += series.total;
            }
        }
        let reasons: Vec<Value> = all
            .top
            .get("reason")
            .map(|top| {
                top.iter()
                    .take(10)
                    .map(|(name, count)| json!({"name": name, "count": count}))
                    .collect()
            })
            .unwrap_or_default();
        let by_route: Vec<Value> = all
            .top
            .get("route")
            .map(|top| {
                top.iter()
                    .take(10)
                    .map(|(name, count)| json!({"name": name, "count": count}))
                    .collect()
            })
            .unwrap_or_default();
        one["last_day"] = json!({
            "counted": true, "requests": all.total, "blocked": blocked, "would_block": would,
            "trend": line, "blocked_trend": blocked_line,
            "reasons": reasons, "by_route": by_route,
            "recent": latest.rows.iter().map(pick).collect::<Vec<_>>(),
        });
        json!({"available": true, "note": Value::Null, "from": all.from, "to": all.to})
    }
}

/// The documents of the API, for the page of the API reference and the
/// test that holds every reply to it.
pub(crate) fn example() -> (Value, Value) {
    let domain = json!({
        "key": "api.example.com", "name": "api.example.com", "status": "observing",
        "protection": {"enforce": 0, "shadow": 1}, "route_count": 1,
        "routes": [{"id": "app", "methods": [], "path": null, "path_prefix": "/", "upstream": "app",
            "on_engine_error": "fail-closed", "crs": {"state": "off", "source": "none"},
            "rules": [], "rate_limits": [], "flows": [], "features": [], "status": "none"}],
        "routes_cut": false, "upstreams": ["app"], "flows": [], "rules": 0, "rate_limits": 0,
        "last_day": {"counted": true, "requests": 120, "blocked": 3, "would_block": 4, "trend": [5, 6], "blocked_trend": [1, 2]},
    });
    let stats =
        json!({"available": true, "note": null, "from": 1_800_000_000u64, "to": 1_800_086_400u64});
    let global = json!({"rules": 0, "crs_report": false, "crs_default": null});
    let listeners = json!({"known": false, "note": "The admin server does not learn the listeners of the proxies."});
    let list = json!({
        "domains": [domain], "version": 1, "stats": stats, "global": global,
        "listeners": listeners, "known_upstreams": [{"name": "app", "honeypot": false}], "cut": false,
    });
    let one = json!({
        "domain": domain, "version": 1, "stats": stats, "global": global,
        "listeners": listeners, "known_upstreams": [{"name": "app", "honeypot": false}],
    });
    (list, one)
}
