//! The endpoints of a pool with a `dns` line, see section 2 and
//! One thread asks the resolver of the system for each such pool
//! in turn, checks every address of every answer, and gives the places of
//! the pool to what passed.
//!
//! The proxy connects to the addresses that were checked and never to the
//! name, so there is no second lookup between the check and the use. A
//! request reads the places of its pool and never waits for this thread.
use super::{Trust, pools::Served, select::Rng};
use crate::config::{Config, one};
use arc_swap::ArcSwap;
use arkgate_state::address::{self, Class};
use std::{
    collections::HashSet,
    net::{SocketAddr, ToSocketAddrs},
    sync::{Arc, LazyLock},
    time::Duration,
};

/// Most addresses of one answer that are looked at. The pool takes at most
/// 32 of them.
const MAX_ANSWER: usize = 256;

/// The endpoints that the `dns` lines of this process have now. Only the
/// thread of `start` writes it.
static TAKEN: LazyLock<ArcSwap<HashSet<SocketAddr>>> = LazyLock::new(ArcSwap::default);

/// The endpoints that the `dns` lines of this process have now, for the
/// check of a snapshot: none of its upstreams may be one of them.
pub fn taken() -> Arc<HashSet<SocketAddr>> {
    TAKEN.load_full()
}

/// Who answers a question for the addresses of a name.
pub trait Resolver {
    fn ask(&mut self, name: &str, port: u16) -> std::io::Result<Vec<SocketAddr>>;
}

/// The resolver of the system, as the standard library asks it.
pub struct System;

impl Resolver for System {
    fn ask(&mut self, name: &str, port: u16) -> std::io::Result<Vec<SocketAddr>> {
        Ok((name, port).to_socket_addrs()?.take(MAX_ANSWER).collect())
    }
}

/// The rule for an address of an answer. It is the rule of an upstream of a
/// snapshot, `address::upstream`, and three more: never the prefix that
/// stands for a pool, never the address of another upstream of the file, a
/// honeypot included, and never an address that the caller names as taken.
pub struct Rule {
    networks: Vec<ipnet::IpNet>,
    used: Vec<SocketAddr>,
    fixed: HashSet<SocketAddr>,
}

impl Rule {
    pub fn of(config: &Config) -> Self {
        let single = config.upstreams.iter().map(|u| u.address);
        let pooled = config
            .pools
            .iter()
            .flat_map(|p| p.endpoints.iter().map(|e| e.address));
        Self {
            networks: config.upstream_networks.clone(),
            used: config.used(),
            fixed: single.chain(pooled).map(one).collect(),
        }
    }

    pub fn allows(&self, address: SocketAddr, taken: &HashSet<SocketAddr>) -> bool {
        let seen = address::classify(address.ip().to_canonical());
        address.port() != 0
            && seen.class != Class::Discard
            && address::upstream(address, &self.networks, &self.used).is_ok()
            && !self.fixed.contains(&address)
            && !taken.contains(&address)
    }
}

/// An answer after its check.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Checked {
    pub addresses: Vec<SocketAddr>,
    /// Addresses that the rule refused.
    pub refused: usize,
    /// More addresses passed than the pool takes.
    pub cut: bool,
}

/// Checks one answer: every address gets the port of the file and its one
/// written form, the answer is sorted, each address counts once, the rule
/// is asked for each, and what passed is cut to `max`.
pub fn check(
    answer: &[SocketAddr],
    port: u16,
    max: usize,
    allowed: impl Fn(SocketAddr) -> bool,
) -> Checked {
    let mut all: Vec<SocketAddr> = answer
        .iter()
        .take(MAX_ANSWER)
        .map(|found| one(SocketAddr::new(found.ip(), port)))
        .collect();
    all.sort();
    all.dedup();
    let before = all.len();
    all.retain(|address| allowed(*address));
    let refused = before - all.len();
    let cut = all.len() > max;
    all.truncate(max);
    Checked {
        addresses: all,
        refused,
        cut,
    }
}

/// What one question did, for the log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Round {
    /// A good answer. The numbers are the endpoints that came and left.
    Seated { added: usize, removed: usize },
    /// No good answer, and the last good one is still kept.
    Kept,
    /// No good answer for longer than the file keeps one: the pool has no
    /// endpoint now. `had` says how many it lost with this round.
    Emptied { had: usize },
}

/// One question for one pool. `taken` are the addresses that another pool
/// or a snapshot has now. `count` gets the words of the metric: `ok`,
/// `error`, `empty`, once `refused_address` for each refused address, and
/// `cut`.
pub fn round(
    pool: &Served,
    resolver: &mut dyn Resolver,
    rule: &Rule,
    taken: &HashSet<SocketAddr>,
    now_ms: u64,
    count: &mut dyn FnMut(&'static str),
) -> Round {
    let Some(source) = pool.source() else {
        return Round::Kept;
    };
    let good = match resolver.ask(&source.name, source.port) {
        Err(_) => {
            count("error");
            None
        }
        Ok(answer) => {
            let checked = check(&answer, source.port, source.max, |address| {
                rule.allows(address, taken)
            });
            for _ in 0..checked.refused {
                count("refused_address");
            }
            if checked.cut {
                count("cut");
            }
            if checked.addresses.is_empty() {
                count("empty");
                None
            } else {
                Some(checked.addresses)
            }
        }
    };
    if let Some(addresses) = good
        && let Ok(change) = pool.seat(&addresses, now_ms, true)
    {
        count("ok");
        return Round::Seated {
            added: change.added,
            removed: change.removed,
        };
    }
    if !pool.keeps(now_ms) {
        let had = pool.seat(&[], now_ms, false).map_or(0, |c| c.removed);
        return Round::Emptied { had };
    }
    Round::Kept
}

/// 90 to 110 percent of `base_ms`, so that the proxies of one file do not
/// ask the resolver in the same moment for ever.
fn spread(base_ms: u64, rng: &mut Rng) -> u64 {
    base_ms - base_ms / 10 + rng.below(base_ms / 5 + 1)
}

/// The addresses that a pool must not take: those of the other pools with a
/// `dns` line and those of the upstreams of the snapshot in use.
fn others(
    pools: &[Arc<Served>],
    at: usize,
    snapshot: &dyn Fn() -> Vec<SocketAddr>,
) -> HashSet<SocketAddr> {
    let found = pools
        .iter()
        .enumerate()
        .filter(|(other, _)| *other != at)
        .flat_map(|(_, pool)| pool.addresses());
    found.chain(snapshot().into_iter().map(one)).collect()
}

fn publish(pools: &[Arc<Served>]) {
    let all: HashSet<SocketAddr> = pools.iter().flat_map(|pool| pool.addresses()).collect();
    TAKEN.store(Arc::new(all));
}

/// Starts the thread `upstream-dns` when the file has a pool with a `dns`
/// line. Nothing runs, and no thread starts, for a file without one. The
/// proxy does not wait for the first answer: until then such a pool has no
/// endpoint and answers `503`.
///
/// `snapshot` gives the addresses of the upstreams of the snapshot in use.
pub fn start(
    trust: Arc<Trust>,
    config: &Config,
    snapshot: impl Fn() -> Vec<SocketAddr> + Send + 'static,
) -> std::io::Result<()> {
    let pools: Vec<Arc<Served>> = trust
        .pools()
        .iter()
        .filter(|pool| pool.source().is_some())
        .cloned()
        .collect();
    if pools.is_empty() {
        return Ok(());
    }
    let rule = Rule::of(config);
    std::thread::Builder::new()
        .name("upstream-dns".into())
        .spawn(move || {
            let mut rng = Rng::seeded().unwrap_or_else(|_| Rng::new(1));
            let mut resolver = System;
            // When each pool is asked next, in milliseconds of the clock of
            // the pools. All are asked at once at the start.
            let mut due = vec![0u64; pools.len()];
            // Whether the last round of a pool refused an address, so that
            // the log names the pool once for a series.
            let mut refusing = vec![false; pools.len()];
            loop {
                let now = trust.now_ms();
                for (at, pool) in pools.iter().enumerate() {
                    if due.get(at).is_some_and(|at| *at > now) {
                        continue;
                    }
                    let Some(source) = pool.source() else {
                        continue;
                    };
                    let taken = others(&pools, at, &snapshot);
                    let mut refused = false;
                    let did = round(
                        pool,
                        &mut resolver,
                        &rule,
                        &taken,
                        trust.now_ms(),
                        &mut |word| {
                            refused |= word == "refused_address";
                            trust.stat(|s| s.discovery(pool.name(), word));
                        },
                    );
                    publish(&pools);
                    let name = pool.name();
                    match did {
                        Round::Seated { added, removed } if added + removed > 0 => eprintln!(
                            "upstream {name}: {} endpoints by dns, {added} new and {removed} gone",
                            pool.endpoints()
                        ),
                        Round::Emptied { had } if had > 0 => eprintln!(
                            "upstream {name}: no good answer by dns for too long, the pool has no endpoint"
                        ),
                        _ => {}
                    }
                    if let Some(noted) = refusing.get_mut(at) {
                        if refused && !*noted {
                            eprintln!(
                                "upstream {name}: an address of the dns answer is not allowed and is left out"
                            );
                        }
                        *noted = refused;
                    }
                    let wait = spread(u64::from(source.refresh) * 1000, &mut rng);
                    if let Some(next) = due.get_mut(at) {
                        *next = trust.now_ms().saturating_add(wait);
                    }
                }
                let next = due.iter().copied().min().unwrap_or(0);
                let wait = next.saturating_sub(trust.now_ms()).clamp(100, 5000);
                std::thread::sleep(Duration::from_millis(wait));
            }
        })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::upstream::model::tests::parse;

    /// A resolver that hands out the answers of a test, one for a question.
    struct Fixed(Vec<std::io::Result<Vec<SocketAddr>>>);

    impl Resolver for Fixed {
        fn ask(&mut self, _: &str, _: u16) -> std::io::Result<Vec<SocketAddr>> {
            if self.0.is_empty() {
                return Err(std::io::Error::other("no answer"));
            }
            self.0.remove(0)
        }
    }

    fn sockets(list: &[&str]) -> Vec<SocketAddr> {
        list.iter().map(|text| text.parse().unwrap()).collect()
    }

    const POOL: &str =
        "upstream name=\"app\" { dns \"app.internal\" port=8080 refresh=5 keep=60 max=4 }";

    fn pool(extra: &str) -> (Config, Arc<Trust>, Arc<Served>) {
        let config = parse(&format!("{POOL}\n{extra}")).unwrap();
        let trust = Arc::new(Trust::of(&config).unwrap());
        let served = trust.pools().iter().next().unwrap().clone();
        (config, trust, served)
    }

    fn ask(
        pool: &Served,
        rule: &Rule,
        answer: std::io::Result<Vec<SocketAddr>>,
        now_ms: u64,
    ) -> (Round, Vec<&'static str>) {
        let mut words = Vec::new();
        let did = round(
            pool,
            &mut Fixed(vec![answer]),
            rule,
            &HashSet::new(),
            now_ms,
            &mut |word| words.push(word),
        );
        (did, words)
    }

    #[test]
    fn an_answer_gets_the_port_of_the_file_is_sorted_and_cut() {
        let answer = sockets(&[
            "10.20.0.9:1",
            "10.20.0.3:2",
            "[::ffff:10.20.0.3]:3",
            "10.20.0.7:4",
            "192.0.2.1:5",
        ]);
        let inside = |address: SocketAddr| address.ip().to_string().starts_with("10.");
        let checked = check(&answer, 8080, 2, inside);
        assert_eq!(
            checked,
            Checked {
                addresses: sockets(&["10.20.0.3:8080", "10.20.0.7:8080"]),
                refused: 1,
                cut: true,
            }
        );
        assert_eq!(check(&[], 8080, 2, inside), Checked::default());
    }

    #[test]
    fn the_rule_refuses_what_no_upstream_may_be() {
        let (config, _, _) = pool(
            "upstream name=\"single\" address=\"10.20.0.1:8080\"\nupstream name=\"trap\" address=\"10.20.0.2:8080\" honeypot=#true\nupstream name=\"fixed\" { endpoint \"10.20.0.4:8080\" }",
        );
        let rule = Rule::of(&config);
        let none = HashSet::new();
        let allows = |text: &str| rule.allows(text.parse().unwrap(), &none);
        assert!(allows("10.20.0.9:8080"));
        for refused in [
            // Outside the networks of the file, and what a wide network
            // would not allow either.
            "192.0.2.1:8080",
            "127.0.0.1:8080",
            "169.254.169.254:8080",
            "[::1]:8080",
            "0.0.0.0:8080",
            // The prefix that stands for a pool with a dns line.
            "[100::1]:8080",
            // Another upstream of the file, a honeypot and an endpoint.
            "10.20.0.1:8080",
            "10.20.0.2:8080",
            "10.20.0.4:8080",
            "10.20.0.9:0",
        ] {
            assert!(!allows(refused), "{refused}");
        }
        let taken: HashSet<SocketAddr> = sockets(&["10.20.0.9:8080"]).into_iter().collect();
        assert!(!rule.allows("10.20.0.9:8080".parse().unwrap(), &taken));
    }

    #[test]
    fn a_pool_has_no_endpoint_before_its_first_answer() {
        let (config, trust, served) = pool("");
        let target = config.peer("app", false).unwrap();
        assert_eq!(served.endpoints(), 0);
        assert!(!trust.usable(target));
        assert!(matches!(
            trust.resolve_at(target, 0),
            Err(crate::upstream::pools::Refusal::Denied(_, _))
        ));
    }

    #[test]
    fn answers_seat_and_unseat_and_a_failure_keeps_the_set_for_a_time() {
        let (config, trust, served) = pool("");
        let rule = Rule::of(&config);
        let target = config.peer("app", false).unwrap();
        let first = sockets(&["10.20.0.5:9", "10.20.0.6:9"]);
        let (did, words) = ask(&served, &rule, Ok(first), 1_000);
        assert_eq!(
            did,
            Round::Seated {
                added: 2,
                removed: 0
            }
        );
        assert_eq!(words, ["ok"]);
        assert_eq!(
            served.addresses(),
            sockets(&["10.20.0.5:8080", "10.20.0.6:8080"])
        );
        let chosen = trust.resolve_at(target, 1_000).unwrap();
        assert!(served.addresses().contains(&chosen.target.address));
        drop(chosen);

        // One stays at its place, one leaves, one comes.
        let second = sockets(&["10.20.0.6:9", "10.20.0.7:9"]);
        let (did, _) = ask(&served, &rule, Ok(second), 2_000);
        assert_eq!(
            did,
            Round::Seated {
                added: 1,
                removed: 1
            }
        );
        assert_eq!(
            served.addresses(),
            sockets(&["10.20.0.7:8080", "10.20.0.6:8080"])
        );

        // A failure, an empty answer and an answer of refused addresses
        // keep the set while the last good answer is younger than `keep`.
        let (did, words) = ask(&served, &rule, Err(std::io::Error::other("down")), 30_000);
        assert_eq!((did, words), (Round::Kept, vec!["error"]));
        let (did, words) = ask(&served, &rule, Ok(Vec::new()), 40_000);
        assert_eq!((did, words), (Round::Kept, vec!["empty"]));
        let outside = sockets(&["127.0.0.1:9", "192.0.2.9:9"]);
        let (did, words) = ask(&served, &rule, Ok(outside), 50_000);
        assert_eq!(did, Round::Kept);
        assert_eq!(words, ["refused_address", "refused_address", "empty"]);
        assert_eq!(served.endpoints(), 2);
        assert!(trust.resolve_at(target, 50_000).is_ok());

        // After `keep` the pool is emptied and answers for itself.
        let (did, _) = ask(&served, &rule, Err(std::io::Error::other("down")), 62_001);
        assert_eq!(did, Round::Emptied { had: 2 });
        assert_eq!(served.endpoints(), 0);
        assert!(trust.resolve_at(target, 62_001).is_err());
    }

    #[test]
    fn a_set_that_nobody_refreshes_is_not_used_for_ever() {
        let (config, trust, served) = pool("");
        let rule = Rule::of(&config);
        let target = config.peer("app", false).unwrap();
        ask(&served, &rule, Ok(sockets(&["10.20.0.5:9"])), 1_000);
        // keep=60 and two times refresh=5 after the answer at 1000 ms.
        assert!(trust.resolve_at(target, 71_000).is_ok());
        assert!(trust.resolve_at(target, 71_001).is_err());
        assert_eq!(served.endpoints(), 1, "the thread has not come by");
    }

    #[test]
    fn an_answer_of_more_than_the_pool_takes_is_cut_and_counted() {
        let (config, _, served) = pool("");
        let rule = Rule::of(&config);
        let many: Vec<SocketAddr> = (1..=9)
            .map(|n| format!("10.20.1.{n}:9").parse().unwrap())
            .collect();
        let (_, words) = ask(&served, &rule, Ok(many), 0);
        assert_eq!(words, ["cut", "ok"]);
        assert_eq!(served.endpoints(), 4);
    }

    #[test]
    fn the_name_of_an_endpoint_is_the_same_when_it_comes_back() {
        let (config, trust, served) = pool("");
        let rule = Rule::of(&config);
        let one = sockets(&["10.20.0.5:9"]);
        ask(&served, &rule, Ok(one.clone()), 0);
        let before = served.endpoint_states(trust.now_ms());
        ask(&served, &rule, Ok(sockets(&["10.20.0.6:9"])), 1);
        ask(&served, &rule, Ok(one), 2);
        assert_eq!(served.endpoint_states(trust.now_ms()), before);
    }
}
