//! A flow proposed from traffic: which routes the same client called one
//! after the other. It reads a bounded sample of the history, keeps nothing
//! and puts no client address into its answer.
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::HashMap;

/// The newest events that one question reads.
pub(crate) const MAX_EVENTS: usize = 50_000;
const MAX_CLIENTS: usize = 10_000;
const MAX_ROUTES: usize = 64;
/// The next request of a client counts as a hop within this many seconds.
const HOP_S: u64 = 600;
/// Gaps kept per hop for the median.
const MAX_GAPS: usize = 2_000;
const MAX_HOPS_SHOWN: usize = 500;
const MAX_STEPS: usize = 32;
const MAX_ALTERNATIVES: usize = 4;
const MOST_MINUTES: u64 = 1440;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Asked {
    pub last: u64,
}

impl Asked {
    pub(crate) fn valid(&self) -> bool {
        (1..=MOST_MINUTES).contains(&self.last)
    }
}

#[derive(Default)]
struct Hop {
    clients: u32,
    requests: u32,
    last_client: usize,
    gaps: Vec<u32>,
}

/// Events are (second, number of the request, client, route), in any order.
/// The number of its proxy orders the requests of a client in one second.
pub(crate) fn suggest(events: &[(u64, u64, String, String)]) -> Value {
    let mut clients: HashMap<&str, usize> = HashMap::new();
    let mut routes: HashMap<&str, usize> = HashMap::new();
    let mut names: Vec<&str> = Vec::new();
    // Per client its (second, number, route) list.
    let mut walks: Vec<Vec<(u64, u64, usize)>> = Vec::new();
    let mut taken = 0usize;
    for (time, number, client, route) in events.iter().take(MAX_EVENTS) {
        let valid = route
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
        if !valid {
            continue;
        }
        let route_at = match routes.get(route.as_str()) {
            Some(at) => *at,
            None if names.len() < MAX_ROUTES => {
                routes.insert(route, names.len());
                names.push(route);
                names.len() - 1
            }
            None => continue,
        };
        let client_at = match clients.get(client.as_str()) {
            Some(at) => *at,
            None if walks.len() < MAX_CLIENTS => {
                clients.insert(client, walks.len());
                walks.push(Vec::new());
                walks.len() - 1
            }
            None => continue,
        };
        walks[client_at].push((*time, *number, route_at));
        taken += 1;
    }
    let mut requests = vec![0u32; names.len()];
    let mut seen_by = vec![0u32; names.len()];
    let mut last_by = vec![usize::MAX; names.len()];
    let mut hops: HashMap<(usize, usize), Hop> = HashMap::new();
    for (who, walk) in walks.iter_mut().enumerate() {
        walk.sort_unstable();
        for (at, (time, _, route)) in walk.iter().enumerate() {
            requests[*route] += 1;
            if last_by[*route] != who {
                last_by[*route] = who;
                seen_by[*route] += 1;
            }
            let Some((next, _, other)) = walk.get(at + 1) else {
                continue;
            };
            let gap = next - time;
            if other == route || gap > HOP_S {
                continue;
            }
            let hop = hops.entry((*route, *other)).or_insert_with(|| Hop {
                last_client: usize::MAX,
                ..Hop::default()
            });
            hop.requests += 1;
            if hop.last_client != who {
                hop.last_client = who;
                hop.clients += 1;
            }
            if hop.gaps.len() < MAX_GAPS {
                hop.gaps.push(gap as u32);
            }
        }
    }
    let mut hops: Vec<((usize, usize), Hop)> = hops.into_iter().collect();
    hops.sort_by(|a, b| (b.1.clients, b.1.requests, a.0).cmp(&(a.1.clients, a.1.requests, b.0)));
    let median = |gaps: &mut Vec<u32>| {
        gaps.sort_unstable();
        gaps.get(gaps.len() / 2).copied().unwrap_or(0)
    };
    let shown: Vec<Value> = hops
        .iter_mut()
        .take(MAX_HOPS_SHOWN)
        .map(|((from, to), hop)| {
            json!({"from": names[*from], "to": names[*to], "clients": hop.clients,
                "requests": hop.requests, "median_gap_s": median(&mut hop.gaps)})
        })
        .collect();
    let proposal = proposal(&names, &hops);
    let mut by_route: Vec<usize> = (0..names.len()).collect();
    by_route.sort_by_key(|at| (std::cmp::Reverse(requests[*at]), names[*at]));
    let routes_out: Vec<Value> = by_route
        .iter()
        .map(|at| json!({"id": names[*at], "requests": requests[*at], "clients": seen_by[*at]}))
        .collect();
    json!({"events": taken, "clients": walks.len(), "routes": routes_out,
        "hops": shown, "proposal": proposal})
}

/// The hops that at least half as many clients took as the most shared one,
/// without the ones that would close a circle, as one flow block in shadow.
fn proposal(names: &[&str], hops: &[((usize, usize), Hop)]) -> String {
    let Some(top) = hops.first().map(|(_, hop)| hop.clients) else {
        return String::new();
    };
    let floor = if top >= 2 { top.div_ceil(2).max(2) } else { 1 };
    let mut into: HashMap<usize, Vec<usize>> = HashMap::new();
    let mut order: Vec<usize> = Vec::new();
    let reaches = |into: &HashMap<usize, Vec<usize>>, from: usize, goal: usize| {
        let (mut stack, mut seen) = (vec![from], vec![from]);
        while let Some(at) = stack.pop() {
            if at == goal {
                return true;
            }
            for before in into.get(&at).into_iter().flatten() {
                if !seen.contains(before) {
                    seen.push(*before);
                    stack.push(*before);
                }
            }
        }
        false
    };
    for ((from, to), hop) in hops {
        if hop.clients < floor {
            continue;
        }
        // The edge from -> to closes a circle when `from` already waits for `to`.
        if reaches(&into, *from, *to) {
            continue;
        }
        let wanted = [*from, *to].iter().filter(|at| !order.contains(at)).count();
        if order.len() + wanted > MAX_STEPS {
            continue;
        }
        if into
            .get(to)
            .is_some_and(|list| list.len() >= MAX_ALTERNATIVES)
        {
            continue;
        }
        for at in [*from, *to] {
            if !order.contains(&at) {
                order.push(at);
            }
        }
        into.entry(*to).or_default().push(*from);
    }
    if order.is_empty() {
        return String::new();
    }
    let mut used: Vec<String> = Vec::new();
    let mut step_of: HashMap<usize, String> = HashMap::new();
    for at in &order {
        let name = free(&slug(names[*at]), &used);
        used.push(name.clone());
        step_of.insert(*at, name);
    }
    let mut out = String::from(
        "flow \"suggested\" {\n    mode \"shadow\"\n    bind \"ticket\"\n    carrier \"cookie\"\n    expires \"15m\"\n",
    );
    for at in &order {
        let mut parts: Vec<String> = into
            .get(at)
            .into_iter()
            .flatten()
            .map(|from| format!("after \"{}\"", step_of[from]))
            .collect();
        parts.sort();
        let block = if parts.is_empty() {
            String::new()
        } else {
            format!(" {{ {} }}", parts.join("; "))
        };
        out.push_str(&format!(
            "    step \"{}\" route=\"{}\"{block}\n",
            step_of[at], names[*at]
        ));
    }
    out.push_str("}\n");
    out
}

/// A step name of a route id: small letters, digits and dashes, starting with a letter.
fn slug(route: &str) -> String {
    let mut base: String = route
        .to_ascii_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    base = base.trim_matches('-').to_owned();
    if !base.starts_with(|c: char| c.is_ascii_lowercase()) {
        base = format!("step-{base}").trim_end_matches('-').to_owned();
    }
    base.truncate(40);
    base.trim_end_matches('-').to_owned()
}

fn free(base: &str, used: &[String]) -> String {
    if !used.iter().any(|one| one == base) {
        return base.to_owned();
    }
    (2..)
        .map(|n| format!("{base}-{n}"))
        .find(|name| !used.contains(name))
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_requests_of_one_second_are_read_in_the_order_of_their_numbers() {
        // Ten fast clients take three routes in one second each, and the
        // events come sorted by the name of the route.
        let path = ["start", "confirm", "submit"];
        let mut events: Vec<(u64, u64, String, String)> = (0..10u64)
            .flat_map(|who| {
                let one = move |(at, route): (usize, &&str)| {
                    let client = format!("198.51.100.{who}");
                    (
                        1_800_000_000 + who,
                        who * 100 + at as u64,
                        client,
                        (*route).to_owned(),
                    )
                };
                path.iter().enumerate().map(one).collect::<Vec<_>>()
            })
            .collect();
        events.sort_by(|a, b| (&a.3, &a.2).cmp(&(&b.3, &b.2)));
        let answer = suggest(&events);
        let hops: Vec<(String, String, u64)> = (answer["hops"].as_array().unwrap().iter())
            .map(|hop| {
                let name = |key: &str| hop[key].as_str().unwrap().to_owned();
                (name("from"), name("to"), hop["clients"].as_u64().unwrap())
            })
            .collect();
        let hop = |from: &str, to: &str| (from.to_owned(), to.to_owned(), 10);
        // Two hops that ten clients took, and none that the order of the
        // events alone would give, such as `confirm` before `start`.
        assert_eq!(hops, [hop("confirm", "submit"), hop("start", "confirm")]);
    }
}
