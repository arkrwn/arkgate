//! The usual order of the routes proposed from traffic: with
//! which route the clients of the gateway start a visit and which route
//! they ask for after which. It reads a bounded sample of the history,
//! keeps nothing and puts no client address into its answer. A proposal is
//! a form for a person to read and to change: nothing here changes a policy.
//!
//! An order is also replayed over the same sample with the code of the
//! proxy, so the answer says how many clients the signal would have seen.
use arkgate_behavior::{Analyzer, Cell, Hashed, Observation};
use arkgate_engine::ir;
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::HashMap;

/// The newest events that one question reads.
pub(crate) const MAX_EVENTS: usize = 50_000;
const MAX_CLIENTS: usize = 10_000;
const MOST_MINUTES: u64 = 1440;
const MAX_HOPS_SHOWN: usize = 500;
const MAX_STRAYS_SHOWN: usize = 20;
/// The fewest clients that a start or a hop of a proposal has.
const LEAST_CLIENTS: u32 = 3;
const MOST_LEAST_CLIENTS: u32 = 1_000;
/// A hop of a proposal was taken by at least one in this many of the
/// clients of its route, and a start by one in this many of all clients.
const SHARE: u32 = 20;
const TICKS_A_SECOND: u64 = 10;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Asked {
    pub last: u64,
    /// The fewest clients of a hop of the proposal.
    #[serde(default)]
    pub clients: Option<u32>,
    /// A policy to read the routes and the order from. Without one the
    /// active policy is read.
    #[serde(default)]
    pub text: Option<String>,
}

impl Asked {
    pub(crate) fn valid(&self) -> bool {
        (1..=MOST_MINUTES).contains(&self.last)
            && (self.clients).is_none_or(|least| (1..=MOST_LEAST_CLIENTS).contains(&least))
    }
}

/// One stored request: its second, the number that its proxy gave it, its
/// client, its route and whether the gateway let it through. A request that
/// matched no route has none.
pub(crate) struct Walked {
    pub time: u64,
    /// Orders the requests of one second. Two proxies count apart, so the
    /// requests of one client and one second on two proxies have no order
    /// that anyone could know.
    pub number: u64,
    pub client: String,
    pub route: String,
    pub allowed: bool,
}

#[derive(Clone)]
struct Count {
    clients: u32,
    requests: u32,
    last_client: usize,
}

impl Default for Count {
    fn default() -> Self {
        Self {
            clients: 0,
            requests: 0,
            last_client: usize::MAX,
        }
    }
}

impl Count {
    /// Clients are counted one after the other, so the last one is enough
    /// to count each of them once.
    fn add(&mut self, who: usize) {
        self.requests += 1;
        if self.last_client != who {
            self.last_client = who;
            self.clients += 1;
        }
    }
}

/// What the sample says about the routes of `policy`, a proposal of an
/// order and the replay of the proposal and of the order that the policy
/// has. `from` is the first second of the period.
pub(crate) fn learn(
    events: &[Walked],
    policy: &ir::CompiledPolicy,
    from: u64,
    asked: &Asked,
) -> Value {
    let least = asked.clients.unwrap_or(LEAST_CLIENTS);
    let now = policy.behavior.as_ref().and_then(|b| b.order.as_ref());
    let gap_ticks = now.map_or(ir::Behavior::DEFAULT_ORDER_GAP_TICKS, |order| {
        order.gap_ticks
    });
    let gap_s = (u64::from(gap_ticks) / TICKS_A_SECOND).max(1);
    let position: HashMap<&str, usize> = (policy.routes.iter().enumerate())
        .map(|(at, route)| (route.id.as_str(), at))
        .collect();
    let name = |at: usize| policy.routes[at].id.as_str();

    // Each client with its (second, route) list, and whether the gateway
    // refused one of its requests. Such a client teaches nothing.
    let mut clients: HashMap<&str, usize> = HashMap::new();
    let mut read: Vec<Vec<(u64, u64, usize)>> = Vec::new();
    let mut refused: Vec<bool> = Vec::new();
    let mut taken = 0usize;
    for event in events.iter().take(MAX_EVENTS) {
        let who = match clients.get(event.client.as_str()) {
            Some(at) => *at,
            None if read.len() < MAX_CLIENTS => {
                clients.insert(&event.client, read.len());
                read.push(Vec::new());
                refused.push(false);
                read.len() - 1
            }
            None => continue,
        };
        refused[who] |= !event.allowed;
        if let Some(route) = position.get(event.route.as_str()) {
            read[who].push((event.time, event.number, *route));
            taken += 1;
        }
    }
    // The order that the requests of a client came in: by their second, and
    // in one second by the number of the proxy. Stable, so what has neither
    // keeps the order that it was read in.
    let ordered = |mut walk: Vec<(u64, u64, usize)>| {
        walk.sort_by_key(|(time, number, _)| (*time, *number));
        let walk = walk.into_iter().map(|(time, _, route)| (time, route));
        walk.collect::<Vec<(u64, usize)>>()
    };
    let walks: Vec<Vec<(u64, usize)>> = read.into_iter().map(ordered).collect();

    let routes = policy.routes.len();
    let (mut seen, mut starts) = (
        vec![Count::default(); routes],
        vec![Count::default(); routes],
    );
    let mut hops: HashMap<(usize, usize), Count> = HashMap::new();
    let mut visitors = 0u32;
    for (who, walk) in walks.iter().enumerate() {
        if refused[who] {
            continue;
        }
        let mut started = false;
        for (at, (time, route)) in walk.iter().enumerate() {
            seen[*route].add(who);
            let before = at.checked_sub(1).map(|at| walk[at]);
            match before {
                Some((then, other)) if time - then <= gap_s => {
                    hops.entry((other, *route)).or_default().add(who);
                }
                // The first request of the sample is the start of a visit
                // only when the period shows the pause before it.
                None if time.saturating_sub(from) <= gap_s => {}
                _ => {
                    starts[*route].add(who);
                    started = true;
                }
            }
        }
        visitors += u32::from(started);
    }

    // At most 64 routes have a place: the ones that most clients asked for.
    let mut ranked: Vec<usize> = (0..routes).filter(|at| seen[*at].clients > 0).collect();
    ranked.sort_by_key(|at| (std::cmp::Reverse(seen[*at].clients), *at));
    ranked.truncate(ir::Behavior::MAX_ORDER_ROUTES);
    let mut has_place = vec![false; routes];
    for at in &ranked {
        has_place[*at] = true;
    }
    let placed = |at: usize| has_place[at];
    let enough = |count: &Count, of: u32| {
        count.clients >= least && u64::from(count.clients) * u64::from(SHARE) >= u64::from(of)
    };
    let mut first: Vec<usize> = (ranked.iter().copied())
        .filter(|at| enough(&starts[*at], visitors))
        .collect();
    first.sort_unstable();
    let kept = |(from, to): (usize, usize), count: &Count| {
        placed(from) && placed(to) && enough(count, seen[from].clients)
    };
    // Only what a visit can reach from a start is part of the proposal.
    let mut reached = first.clone();
    let mut next = 0;
    while let Some(at) = reached.get(next).copied() {
        next += 1;
        let mut more: Vec<usize> = (hops.iter())
            .filter(|((from, to), count)| *from == at && kept((*from, *to), count))
            .map(|((_, to), _)| *to)
            .filter(|to| !reached.contains(to))
            .collect();
        more.sort_unstable();
        reached.append(&mut more);
    }
    reached.sort_unstable();
    let follows = |at: usize| {
        let mut next: Vec<usize> = (hops.iter())
            .filter(|((from, to), count)| *from == at && kept((*from, *to), count))
            .map(|((_, to), _)| *to)
            .collect();
        next.sort_unstable();
        next
    };
    let rows: Vec<(usize, Vec<usize>)> = (reached.iter())
        .map(|at| (*at, follows(*at)))
        .filter(|(_, next)| !next.is_empty())
        .collect();
    let proposed = (!first.is_empty()).then(|| compiled(gap_ticks, &reached, &first, &rows));
    let proposal = proposed.as_ref().map(|_| {
        let after: Vec<Value> = (rows.iter())
            .map(|(at, next)| {
                let next: Vec<&str> = next.iter().map(|to| name(*to)).collect();
                json!({"route": name(*at), "next": next})
            })
            .collect();
        let first: Vec<&str> = first.iter().map(|at| name(*at)).collect();
        json!({"gap": span(gap_s), "first": first, "after": after})
    });

    let mut shown: Vec<(&(usize, usize), &Count)> = hops.iter().collect();
    shown.sort_by_key(|(pair, count)| (std::cmp::Reverse((count.clients, count.requests)), **pair));
    let hops_out: Vec<Value> = (shown.iter().take(MAX_HOPS_SHOWN))
        .map(|((from, to), count)| {
            json!({"from": name(*from), "to": name(*to), "clients": count.clients,
                "requests": count.requests,
                "kept": proposed.is_some() && reached.contains(from) && kept((*from, *to), count)})
        })
        .collect();
    let mut by_route: Vec<usize> = (0..routes).filter(|at| seen[*at].requests > 0).collect();
    by_route.sort_by_key(|at| (std::cmp::Reverse(seen[*at].requests), *at));
    let routes_out: Vec<Value> = (by_route.iter())
        .map(|at| {
            json!({"id": name(*at), "requests": seen[*at].requests,
                "clients": seen[*at].clients, "starts": starts[*at].clients})
        })
        .collect();

    let signal = (policy.behavior.as_ref())
        .and_then(|b| (b.signals.iter()).find(|s| s.id == ir::BehaviorSignalId::UnusualOrder));
    let replayed = |order: &ir::BehaviorOrder| replay(&walks, &refused, order, signal, policy);
    json!({
        "events": taken,
        "clients": walks.len(),
        "left_out": refused.iter().filter(|one| **one).count(),
        "least": least,
        "routes": routes_out,
        "hops": hops_out,
        "proposal": proposal,
        "replay": {
            "proposal": proposed.as_ref().map(replayed),
            "now": now.map(replayed),
        },
    })
}

/// A span of whole seconds as the policy writes it.
fn span(seconds: u64) -> String {
    match seconds {
        s if s % 3_600 == 0 => format!("{}h", s / 3_600),
        s if s % 60 == 0 => format!("{}m", s / 60),
        s => format!("{s}s"),
    }
}

/// The order as the compiler emits it: `routes` ascending, one bit for
/// each place. The names were read from the policy, so nothing can fail.
fn compiled(
    gap_ticks: u32,
    routes: &[usize],
    first: &[usize],
    rows: &[(usize, Vec<usize>)],
) -> ir::BehaviorOrder {
    let place = |route: usize| routes.binary_search(&route).unwrap_or(0);
    let set = |list: &[usize]| {
        list.iter()
            .fold(0u64, |all, route| all | (1 << place(*route)))
    };
    let mut after = vec![0u64; routes.len()];
    for (route, next) in rows {
        after[place(*route)] = set(next);
    }
    ir::BehaviorOrder {
        gap_ticks,
        routes: routes.iter().map(|at| *at as u16).collect(),
        first: set(first),
        after,
        mark: 1,
    }
}

/// Counts every request of the sample as the proxy would with `order` in
/// its policy: the code is the one of the proxy. A client is seen when the
/// signal fired for it at least once. Clients that the gateway refused are
/// counted apart: they show what the signal catches, and the others what it
/// would get wrong.
fn replay(
    walks: &[Vec<(u64, usize)>],
    refused: &[bool],
    order: &ir::BehaviorOrder,
    signal: Option<&ir::BehaviorSignal>,
    policy: &ir::CompiledPolicy,
) -> Value {
    let signal = signal.cloned().unwrap_or(ir::BehaviorSignal {
        id: ir::BehaviorSignalId::UnusualOrder,
        window_ticks: 6_000,
        min_samples: 5,
        distinct: None,
        weight: 100,
    });
    let idle = signal.window_ticks.max(order.gap_ticks).saturating_mul(2);
    let block = ir::Behavior {
        mode: arkgate_engine::Mode::Shadow,
        on_store_error: ir::BehaviorStoreError::Local,
        on_error: ir::BehaviorError::Allow,
        signals: vec![signal],
        scores: Vec::new(),
        idle_ticks: idle,
        entities: ir::BehaviorEntities::default(),
        order: Some(order.clone()),
        global: false,
        routes: Vec::new(),
    };
    let analyzer = Analyzer::new(&block);
    // One cell for each client, as a table that is never full keeps them.
    let mut cells: Vec<Option<Cell>> = vec![None; walks.len()];
    let mut all: Vec<(u64, usize, usize)> = (walks.iter().enumerate())
        .flat_map(|(who, walk)| walk.iter().map(move |(time, route)| (*time, who, *route)))
        .collect();
    all.sort_by_key(|(time, _, _)| *time);
    let start = all.first().map_or(0, |(time, _, _)| *time);
    let at = ir::BehaviorSignalId::UnusualOrder as usize;
    let (mut usual, mut unusual) = (0u64, 0u64);
    let mut fired = vec![false; walks.len()];
    let mut strays = vec![Count::default(); policy.routes.len()];
    // A stray is counted for each client once in a row, so the events of a
    // client are counted in the order of the clients afterwards.
    let mut strayed: Vec<(usize, usize)> = Vec::new();
    for (time, who, route) in all {
        let tick = ((time - start) * TICKS_A_SECOND).min(u64::from(u32::MAX)) as u32;
        let key = Hashed::from_bytes((who as u128).to_le_bytes());
        let seen = Observation::of(tick, None, 200, false, None, key, true).on_route(route as u16);
        // A table drops a cell that was idle for this long.
        let kept = cells[who].take_if(|cell| tick.saturating_sub(cell.touched()) < idle);
        let cell = cells[who].insert(kept.unwrap_or_else(|| Cell::new(key, tick)));
        let verdict = analyzer.observe_cell(cell, &seen, ir::BehaviorEntity::Ip);
        fired[who] |= verdict.fired[at].is_some();
        if refused[who] {
            continue;
        }
        match verdict.hop {
            Some(true) => usual += 1,
            Some(false) => {
                unusual += 1;
                strayed.push((who, route));
            }
            None => {}
        }
    }
    strayed.sort_unstable();
    for (who, route) in strayed {
        strays[route].add(who);
    }
    let mut most: Vec<usize> = (0..strays.len())
        .filter(|at| strays[*at].requests > 0)
        .collect();
    most.sort_by_key(|at| {
        (
            std::cmp::Reverse((strays[*at].clients, strays[*at].requests)),
            *at,
        )
    });
    let strays_out: Vec<Value> = (most.iter().take(MAX_STRAYS_SHOWN))
        .map(|at| {
            json!({"route": policy.routes[*at].id, "clients": strays[*at].clients,
                "requests": strays[*at].requests})
        })
        .collect();
    let count = |want: bool| {
        (fired.iter().zip(refused))
            .filter(|(f, r)| **f && **r == want)
            .count()
    };
    json!({
        "usual": usual,
        "unusual": unusual,
        "seen": count(false),
        "refused_seen": count(true),
        "strays": strays_out,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkgate_config::{Format, formats};

    const FROM: u64 = 1_800_000_000;

    fn route(name: &str) -> String {
        format!(
            "route \"{name}\" {{\n    match path-prefix=\"/{name}/\"\n    upstream \"app\"\n    on-engine-error \"fail-closed\"\n}}\n"
        )
    }

    fn policy(block: &str, routes: &[&str]) -> ir::CompiledPolicy {
        let routes: String = routes.iter().map(|name| route(name)).collect();
        let text = format!("schema-version 1\n{block}\n{routes}");
        let source = formats::parse(Format::Kdl, &text).unwrap();
        arkgate_policy::compile::compile(&source, std::path::Path::new(".")).unwrap()
    }

    const SHOP: [&str; 6] = ["home", "catalog", "item", "cart", "checkout", "export"];

    /// The requests of one client, ten seconds apart, from `start` on.
    fn walk(client: &str, start: u64, routes: &[&str], allowed: bool) -> Vec<Walked> {
        let one = |(at, route): (usize, &&str)| Walked {
            time: start + at as u64 * 10,
            number: at as u64,
            client: client.to_owned(),
            route: (*route).to_owned(),
            allowed,
        };
        routes.iter().enumerate().map(one).collect()
    }

    fn ask(clients: Option<u32>) -> Asked {
        Asked {
            last: 60,
            clients,
            text: None,
        }
    }

    /// Thirty visitors that buy, each after a pause that the period shows.
    fn visitors() -> Vec<Walked> {
        let path = ["home", "catalog", "catalog", "item", "cart", "checkout"];
        (0..30)
            .flat_map(|at| {
                walk(
                    &format!("198.51.100.{at}"),
                    FROM + 700 + at * 7,
                    &path,
                    true,
                )
            })
            .collect()
    }

    const SCRIPT: [&str; 12] = [
        "cart", "export", "cart", "export", "cart", "export", "cart", "export", "cart", "export",
        "cart", "export",
    ];

    #[test]
    fn the_requests_of_one_second_are_read_in_the_order_of_their_numbers() {
        // Fast clients: the whole visit in one second, and the history
        // hands it over sorted by the name of the route, as a collector
        // may. The numbers of the proxy say what came after what.
        let path = ["home", "catalog", "item", "cart", "checkout"];
        let mut events: Vec<Walked> = (0..10u64)
            .flat_map(|who| {
                let one = move |(at, route): (usize, &&str)| Walked {
                    time: FROM + 700 + who,
                    number: who * 100 + at as u64,
                    client: format!("198.51.100.{who}"),
                    route: (*route).to_owned(),
                    allowed: true,
                };
                path.iter().enumerate().map(one).collect::<Vec<_>>()
            })
            .collect();
        events.sort_by(|a, b| (&a.route, &a.client).cmp(&(&b.route, &b.client)));
        let answer = learn(&events, &policy("", &SHOP), FROM, &ask(None));
        assert_eq!(answer["proposal"]["first"], json!(["home"]));
        let after = answer["proposal"]["after"].as_array().unwrap();
        let next = |route: &str| {
            let row = after.iter().find(|row| row["route"] == route).unwrap();
            row["next"].clone()
        };
        assert_eq!(next("home"), json!(["catalog"]));
        assert_eq!(next("catalog"), json!(["item"]));
        assert_eq!(next("item"), json!(["cart"]));
        assert_eq!(next("cart"), json!(["checkout"]));
        assert_eq!(after.len(), 4);
        assert_eq!(answer["replay"]["proposal"]["unusual"], 0);
        assert_eq!(answer["replay"]["proposal"]["usual"], 50);
    }

    #[test]
    fn the_order_of_a_shop_is_learned_from_its_visitors() {
        let mut events = visitors();
        // Two scripts that jump between the cart and the export. The
        // gateway did not refuse them, and two clients are below the least.
        for at in 0..2 {
            events.extend(walk(&format!("203.0.113.{at}"), FROM + 900, &SCRIPT, true));
        }
        let shop = policy("", &SHOP);
        let answer = learn(&events, &shop, FROM, &ask(None));
        assert_eq!(answer["events"], 30 * 6 + 24);
        assert_eq!(
            (&answer["clients"], &answer["left_out"]),
            (&json!(32), &json!(0))
        );
        assert_eq!(
            answer["proposal"],
            json!({"gap": "10m", "first": ["home"], "after": [
                {"route": "home", "next": ["catalog"]},
                {"route": "catalog", "next": ["catalog", "item"]},
                {"route": "item", "next": ["cart"]},
                {"route": "cart", "next": ["checkout"]},
            ]})
        );
        // The hops of the scripts are shown and are no part of the proposal.
        let hop = |from: &str, to: &str| {
            let hops = answer["hops"].as_array().unwrap();
            let found = hops
                .iter()
                .find(|hop| hop["from"] == from && hop["to"] == to);
            found.cloned().unwrap_or(Value::Null)
        };
        assert_eq!(hop("catalog", "item")["clients"], 30);
        assert_eq!(hop("catalog", "item")["kept"], true);
        assert_eq!(
            hop("cart", "export"),
            json!({"from": "cart", "to": "export",
            "clients": 2, "requests": 12, "kept": false})
        );
        assert_eq!(
            answer["routes"][0],
            json!({"id": "catalog", "requests": 60,
            "clients": 30, "starts": 0})
        );
        // The replay with the code of the proxy: every request of a visitor
        // is in order, and both scripts are seen. The export has no place
        // in the proposal, so only their requests for the cart are counted.
        let replay = &answer["replay"]["proposal"];
        assert_eq!(replay["usual"], 30 * 6);
        assert_eq!(replay["unusual"], 12);
        assert_eq!(
            (&replay["seen"], &replay["refused_seen"]),
            (&json!(2), &json!(0))
        );
        assert_eq!(
            replay["strays"],
            json!([{"route": "cart", "clients": 2, "requests": 12}])
        );
        assert!(answer["replay"]["now"].is_null());
        // No address of a client is in the answer.
        let text = answer.to_string();
        assert!(
            !text.contains("198.51.100") && !text.contains("203.0.113"),
            "{text}"
        );
    }

    #[test]
    fn a_client_that_the_gateway_refused_teaches_nothing() {
        let mut events = visitors();
        // Five scripts, enough to be a hop, and the gateway refused each of
        // them once on a path that matched no route.
        for at in 0..5 {
            let client = format!("203.0.113.{at}");
            events.extend(walk(&client, FROM + 900, &SCRIPT, true));
            events.extend(walk(&client, FROM + 990, &[""], false));
        }
        let shop = policy("", &SHOP);
        let answer = learn(&events, &shop, FROM, &ask(None));
        assert_eq!(answer["left_out"], 5);
        let text = answer["hops"].to_string();
        assert!(!text.contains("export"), "{text}");
        assert!(!answer["proposal"].to_string().contains("export"));
        // What the signal would have caught of them, and nobody else.
        let replay = &answer["replay"]["proposal"];
        assert_eq!(
            (&replay["seen"], &replay["refused_seen"]),
            (&json!(0), &json!(5))
        );
        assert_eq!(replay["unusual"], 0);
        // Without the refusal the same five teach their hop.
        events.retain(|event| event.allowed);
        let answer = learn(&events, &shop, FROM, &ask(None));
        assert!(answer["hops"].to_string().contains("export"));
        // A higher least keeps it out of the proposal.
        assert!(answer["proposal"].to_string().contains("export"));
        let answer = learn(&events, &shop, FROM, &ask(Some(6)));
        assert!(!answer["proposal"].to_string().contains("export"));
    }

    #[test]
    fn the_order_of_the_policy_is_replayed_beside_the_proposal() {
        let block = r#"behavior {
    order gap="5m" {
        first "home"
        after "home" "catalog"
        after "catalog" "catalog"
    }
    signal "unusual-order" window="5m" min-samples=2 weight=40
}"#;
        let shop = policy(block, &SHOP);
        let answer = learn(&visitors(), &shop, FROM, &ask(None));
        // The gap of the policy is the gap of the proposal.
        assert_eq!(answer["proposal"]["gap"], "5m");
        // The order of the policy knows nothing after the catalog: item,
        // cart and checkout have no place, so nothing is out of order and
        // nothing is seen. The proposal counts all six requests.
        let now = &answer["replay"]["now"];
        assert_eq!((&now["usual"], &now["unusual"]), (&json!(90), &json!(0)));
        assert_eq!(answer["replay"]["proposal"]["usual"], 180);
        // An order that the visitors do not follow, with the signal of the
        // policy: two requests out of order are enough.
        let block = block
            .replace("after \"home\" \"catalog\"", "after \"home\" \"home\"")
            .replace(
                "after \"catalog\" \"catalog\"",
                "after \"catalog\" \"home\"",
            );
        let answer = learn(&visitors(), &policy(&block, &SHOP), FROM, &ask(None));
        let now = &answer["replay"]["now"];
        assert_eq!((&now["usual"], &now["unusual"]), (&json!(30), &json!(60)));
        assert_eq!(now["seen"], 30);
        assert_eq!(
            now["strays"],
            json!([{"route": "catalog", "clients": 30, "requests": 60}])
        );
    }

    #[test]
    fn little_traffic_and_a_cut_visit_give_no_proposal() {
        let shop = policy("", &SHOP);
        let two: Vec<Walked> = (0..2)
            .flat_map(|at| walk(&format!("198.51.100.{at}"), FROM + 700, &SHOP[..3], true))
            .collect();
        let answer = learn(&two, &shop, FROM, &ask(None));
        assert!(answer["proposal"].is_null());
        assert!(answer["replay"]["proposal"].is_null());
        assert_eq!(answer["hops"][0]["kept"], false);
        // One client is enough when the caller says so.
        let answer = learn(&two, &shop, FROM, &ask(Some(1)));
        assert_eq!(answer["proposal"]["first"], json!(["home"]));
        // The period starts in the middle of the visits: no request shows
        // the pause before it, so nothing is known to start a visit.
        let cut: Vec<Walked> = (0..30)
            .flat_map(|at| walk(&format!("198.51.100.{at}"), FROM + 5, &SHOP[..3], true))
            .collect();
        let answer = learn(&cut, &shop, FROM, &ask(None));
        assert!(answer["proposal"].is_null());
        assert_eq!(answer["routes"][0]["starts"], 0);
        assert_eq!(answer["hops"].as_array().unwrap().len(), 2);
        // Nothing at all.
        let answer = learn(&[], &shop, FROM, &ask(None));
        assert_eq!(
            (&answer["events"], &answer["clients"]),
            (&json!(0), &json!(0))
        );
        assert!(answer["proposal"].is_null());
    }

    #[test]
    fn a_route_that_is_no_route_of_the_policy_is_not_read() {
        let shop = policy("", &SHOP[..2]);
        let answer = learn(&visitors(), &shop, FROM, &ask(None));
        assert_eq!(answer["events"], 30 * 3);
        assert_eq!(
            answer["proposal"],
            json!({"gap": "10m", "first": ["home"], "after": [
                {"route": "home", "next": ["catalog"]},
                {"route": "catalog", "next": ["catalog"]},
            ]})
        );
    }

    #[test]
    fn the_sample_and_the_proposal_are_bounded() {
        for (last, clients, valid) in [
            (0, None, false),
            (1, None, true),
            (1_440, Some(1_000), true),
            (1_441, None, false),
            (60, Some(0), false),
            (60, Some(1_001), false),
        ] {
            let asked = Asked {
                last,
                clients,
                text: None,
            };
            assert_eq!(asked.valid(), valid, "{last} {clients:?}");
        }
        // Seventy routes that every client walks through: 64 have a place.
        let names: Vec<String> = (0..70).map(|at| format!("page-{at:02}")).collect();
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        let wide = policy("", &names);
        let events: Vec<Walked> = (0..4)
            .flat_map(|at| walk(&format!("198.51.100.{at}"), FROM + 700, &names, true))
            .collect();
        let answer = learn(&events, &wide, FROM, &ask(None));
        let after = answer["proposal"]["after"].as_array().unwrap();
        assert_eq!(after.len(), 63);
        assert!(!answer["proposal"].to_string().contains("page-64"));
        assert_eq!(answer["replay"]["proposal"]["usual"], 4 * 64);
        // More clients than the sample keeps: the others are not read.
        let many: Vec<Walked> = (0..MAX_CLIENTS + 50)
            .flat_map(|at| walk(&format!("c{at}"), FROM + 700, &["home"], true))
            .collect();
        let answer = learn(&many, &policy("", &SHOP), FROM, &ask(None));
        assert_eq!(answer["clients"], MAX_CLIENTS);
        assert_eq!(answer["events"], MAX_CLIENTS);
    }

    #[test]
    fn a_proposal_compiles_as_the_order_of_the_policy() {
        // What the form gets is what the compiler takes, and it compiles to
        // the order that was replayed.
        let events = visitors();
        let shop = policy("", &SHOP);
        let answer = learn(&events, &shop, FROM, &ask(None));
        let order: arkgate_config::model::BehaviorOrder =
            serde_json::from_value(answer["proposal"].clone()).unwrap();
        let routes: String = SHOP.iter().map(|name| route(name)).collect();
        let text = format!("schema-version 1\n{routes}");
        let mut source = formats::parse(Format::Kdl, &text).unwrap();
        let block = "schema-version 1\nbehavior {\n    order {\n        first \"home\"\n    }\n    signal \"unusual-order\" weight=40\n}\n";
        let mut with = formats::parse(Format::Kdl, &format!("{block}{routes}")).unwrap();
        with.behavior.as_mut().unwrap().order = Some(order);
        source.behavior = with.behavior;
        let (compiled, warnings) =
            arkgate_policy::compile::compile_with_warnings(&source, std::path::Path::new("."))
                .unwrap();
        assert!(warnings.is_empty(), "{warnings:#?}");
        let found = compiled.behavior.unwrap().order.unwrap();
        assert_eq!(found.routes, [0, 1, 2, 3, 4]);
        assert_eq!(found.first, 0b1);
        assert_eq!(found.after, [0b10, 0b110, 0b1000, 0b1_0000, 0]);
    }
}
