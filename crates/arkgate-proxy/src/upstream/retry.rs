//! Retries of a request at another endpoint, section 2.
//! Experimental, off without a `retry` line.
//!
//! This module holds the rules and the budget. It decides from plain facts
//! and writes nothing. `Lease::retry` in `pools` asks it, and the proxy
//! hooks `fail_to_connect`, `error_while_proxy` and `upstream_response_filter`
//! ask `Lease::retry`.
use super::model::Pool;
use std::sync::atomic::{AtomicU32, Ordering};

/// A token is this many hundredths.
const TOKEN: u32 = 100;
/// The budget holds at most this many tokens, so a burst of retries after
/// a quiet time is at most 10.
const BURST: u32 = 10;

/// How far a request got before the attempt failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sent {
    /// Not one byte of it was written to the endpoint: a connect that
    /// failed, was refused or timed out.
    Nothing,
    /// It was written and no byte of an answer came back.
    NoAnswer { timed_out: bool },
    /// The endpoint answered with this status and nothing of it went on to
    /// the client.
    Status(u16),
}

/// What the proxy knows of the request.
#[derive(Clone, Copy, Debug)]
pub struct Facts<'a> {
    pub method: &'a http::Method,
    /// The body was longer than the replay buffer holds, so it cannot be
    /// sent again whole.
    pub buffer_truncated: bool,
    /// The request holds the step of a sequence flow that refuses a repeat.
    /// A request that does is written to an upstream at most once.
    pub holds_flow_step: bool,
    /// The request has a body.
    pub has_body: bool,
}

/// The facts of a request that the rules need, read from its session.
pub fn facts(session: &mut pingora::proxy::Session, holds_flow_step: bool) -> Facts<'_> {
    let has_body = !session.is_body_empty()
        || session
            .get_retry_buffer()
            .is_some_and(|body| !body.is_empty());
    Facts {
        method: &session.req_header().method,
        buffer_truncated: session.as_ref().retry_buffer_truncated(),
        holds_flow_step,
        has_body,
    }
}

/// The retry rules of a pool, with its budget.
pub struct Plan {
    pub attempts: u8,
    within_ms: u64,
    deposit: u32,
    timeouts: bool,
    put: bool,
    delete: bool,
    statuses: [bool; 3],
    tokens: AtomicU32,
}

impl Plan {
    pub fn of(pool: &Pool) -> Option<Self> {
        let r = pool.retry.as_ref()?;
        let named = |status: u16| pool.retry_status.contains(&status);
        let method = |name: &str| pool.retry_method.iter().any(|m| m == name);
        Some(Self {
            attempts: r.attempts.clamp(2, 3) as u8,
            within_ms: u64::from(r.within) * 1000,
            deposit: r.budget,
            timeouts: r.timeouts,
            put: method("PUT"),
            delete: method("DELETE"),
            statuses: [named(502), named(503), named(504)],
            // The budget starts full.
            tokens: AtomicU32::new(BURST * TOKEN),
        })
    }

    /// A first attempt adds its share of a token, up to the burst.
    pub fn deposit(&self) {
        let _ = self
            .tokens
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |held| {
                Some(held.saturating_add(self.deposit).min(BURST * TOKEN))
            });
    }

    /// Takes one token, or says that there is none.
    fn take(&self) -> bool {
        self.tokens
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |held| {
                held.checked_sub(TOKEN)
            })
            .is_ok()
    }

    /// The tokens held, in hundredths, for the overview and tests.
    pub fn held(&self) -> u32 {
        self.tokens.load(Ordering::Relaxed)
    }

    fn method_ok(&self, method: &http::Method) -> bool {
        match method.as_str() {
            "GET" | "HEAD" | "OPTIONS" => true,
            "PUT" => self.put,
            "DELETE" => self.delete,
            _ => false,
        }
    }

    fn status_listed(&self, status: u16) -> bool {
        match status {
            502 => self.statuses[0],
            503 => self.statuses[1],
            504 => self.statuses[2],
            _ => false,
        }
    }

    /// Whether the time for a retry has passed.
    pub fn too_late(&self, since_first_ms: u64) -> bool {
        since_first_ms > self.within_ms
    }

    /// Whether a retry may be tried, before it costs anything. `count` is
    /// the number of attempts that were made, `since_first_ms` the time
    /// since the first one began.
    pub fn allows(&self, sent: Sent, facts: &Facts<'_>, count: u8, since_first_ms: u64) -> bool {
        if count >= self.attempts || since_first_ms > self.within_ms {
            return false;
        }
        // One byte to the client, a flow step that runs once, or a body that
        // the proxy cannot send again: never.
        if facts.holds_flow_step || facts.buffer_truncated {
            return false;
        }
        match sent {
            Sent::Nothing => true,
            Sent::NoAnswer { timed_out } => {
                self.method_ok(facts.method) && (!timed_out || self.timeouts)
            }
            Sent::Status(status) => {
                self.status_listed(status) && self.method_ok(facts.method) && !facts.has_body
            }
        }
    }

    /// `allows`, and then the budget. The token is taken last, so a retry
    /// that the rules refuse costs nothing. `false` for the budget is the
    /// reason `no_budget` of the metric.
    pub fn spend(&self) -> bool {
        self.take()
    }
}

/// The state of the attempts of one request. It travels from one lease to
/// the next.
#[derive(Clone, Copy, Debug)]
pub struct Attempts {
    /// Attempts made, the current one included.
    pub count: u8,
    /// Endpoints that were tried, by place in the pool. A pool has at most
    /// 32, so a mask is enough.
    pub tried: u32,
    /// The clock of the first attempt.
    pub first_ms: u64,
}

impl Attempts {
    pub fn first(at: usize, now: u64) -> Self {
        Self {
            count: 1,
            tried: bit(at),
            first_ms: now,
        }
    }

    pub fn next(&self, at: usize) -> Self {
        Self {
            count: self.count.saturating_add(1),
            tried: self.tried | bit(at),
            first_ms: self.first_ms,
        }
    }
}

pub fn bit(at: usize) -> u32 {
    1u32.checked_shl(at as u32).unwrap_or(0)
}

/// The bits of the first `count` places.
pub fn bits(count: usize) -> u32 {
    bit(count).wrapping_sub(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plan() -> Plan {
        Plan {
            attempts: 2,
            within_ms: 5000,
            deposit: 10,
            timeouts: false,
            put: false,
            delete: false,
            statuses: [false, true, false],
            tokens: AtomicU32::new(BURST * TOKEN),
        }
    }

    fn facts(method: &http::Method) -> Facts<'_> {
        Facts {
            method,
            buffer_truncated: false,
            holds_flow_step: false,
            has_body: false,
        }
    }

    #[test]
    fn rules_by_how_far_the_request_got() {
        let p = plan();
        let (get, post) = (http::Method::GET, http::Method::POST);
        assert!(p.allows(Sent::Nothing, &facts(&post), 1, 0));
        assert!(p.allows(Sent::NoAnswer { timed_out: false }, &facts(&get), 1, 0));
        assert!(!p.allows(Sent::NoAnswer { timed_out: false }, &facts(&post), 1, 0));
        assert!(!p.allows(Sent::NoAnswer { timed_out: true }, &facts(&get), 1, 0));
        assert!(p.allows(Sent::Status(503), &facts(&get), 1, 0));
        assert!(!p.allows(Sent::Status(500), &facts(&get), 1, 0));
        assert!(!p.allows(Sent::Status(503), &facts(&post), 1, 0));
        let mut held = facts(&get);
        held.holds_flow_step = true;
        assert!(!p.allows(Sent::Nothing, &held, 1, 0));
        assert!(!p.allows(Sent::Nothing, &facts(&get), 2, 0));
        assert!(!p.allows(Sent::Nothing, &facts(&get), 1, 5001));
    }

    #[test]
    fn the_budget_is_a_burst_plus_a_share() {
        let p = plan();
        let mut taken = 0;
        while p.spend() {
            taken += 1;
        }
        assert_eq!(taken, 10);
        for _ in 0..10 {
            p.deposit();
        }
        assert!(p.spend());
        assert!(!p.spend());
    }

    fn methods() -> Vec<http::Method> {
        let mut all: Vec<http::Method> = [
            "GET", "HEAD", "OPTIONS", "POST", "PUT", "DELETE", "PATCH", "CONNECT", "TRACE",
            "PROPFIND", "get", "Get", "LINK",
        ]
        .iter()
        .map(|name| http::Method::from_bytes(name.as_bytes()).unwrap())
        .collect();
        all.dedup();
        all
    }

    fn sents() -> Vec<Sent> {
        let mut all = vec![
            Sent::Nothing,
            Sent::NoAnswer { timed_out: false },
            Sent::NoAnswer { timed_out: true },
        ];
        all.extend(
            [
                0, 200, 204, 301, 400, 429, 499, 500, 501, 502, 503, 504, 505, 599, 999,
            ]
            .map(Sent::Status),
        );
        all
    }

    /// A plan with every permission on, so that only the facts can refuse.
    fn open_plan() -> Plan {
        Plan {
            attempts: 3,
            within_ms: 60_000,
            deposit: 50,
            timeouts: true,
            put: true,
            delete: true,
            statuses: [true, true, true],
            tokens: AtomicU32::new(BURST * TOKEN),
        }
    }

    #[test]
    fn a_request_that_holds_a_flow_step_or_lost_its_body_is_never_sent_again() {
        let p = open_plan();
        for method in methods() {
            for sent in sents() {
                for has_body in [false, true] {
                    for (holds, truncated) in [(true, false), (false, true), (true, true)] {
                        let facts = Facts {
                            method: &method,
                            buffer_truncated: truncated,
                            holds_flow_step: holds,
                            has_body,
                        };
                        for count in 0..3 {
                            assert!(
                                !p.allows(sent, &facts, count, 0),
                                "{method} {sent:?} body {has_body} flow {holds} truncated {truncated} count {count}"
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn a_request_that_may_have_been_acted_on_is_sent_again_only_when_it_is_safe() {
        let (open, closed) = (open_plan(), plan());
        for method in methods() {
            let safe = matches!(method.as_str(), "GET" | "HEAD" | "OPTIONS");
            let idempotent = safe || matches!(method.as_str(), "PUT" | "DELETE");
            for has_body in [false, true] {
                let facts = Facts {
                    method: &method,
                    buffer_truncated: false,
                    holds_flow_step: false,
                    has_body,
                };
                // Nothing was written: any method.
                for p in [&open, &closed] {
                    assert!(p.allows(Sent::Nothing, &facts, 1, 0), "{method}");
                }
                // Written, no answer: an idempotent method, and only when its
                // line is there. POST, PATCH and every other name never.
                let lost = Sent::NoAnswer { timed_out: false };
                assert_eq!(open.allows(lost, &facts, 1, 0), idempotent, "{method}");
                assert_eq!(closed.allows(lost, &facts, 1, 0), safe, "{method}");
                // A timeout needs its own permission.
                let slow = Sent::NoAnswer { timed_out: true };
                assert_eq!(open.allows(slow, &facts, 1, 0), idempotent, "{method}");
                assert!(!closed.allows(slow, &facts, 1, 0), "{method}");
                // A status of the list, for a request that has no body.
                for status in [502, 503, 504] {
                    let listed = Sent::Status(status);
                    assert_eq!(open.allows(listed, &facts, 1, 0), idempotent && !has_body);
                }
                for status in [0, 200, 301, 400, 429, 500, 501, 505, 599] {
                    assert!(!open.allows(Sent::Status(status), &facts, 1, 0), "{status}");
                }
            }
        }
    }

    #[test]
    fn the_limits_of_attempts_and_time_hold_at_the_edge() {
        let p = plan();
        let get = http::Method::GET;
        for sent in sents() {
            assert!(!p.allows(sent, &facts(&get), 2, 0), "{sent:?}");
            assert!(!p.allows(sent, &facts(&get), 255, 0), "{sent:?}");
            assert!(!p.allows(sent, &facts(&get), 1, 5001), "{sent:?}");
            assert!(!p.allows(sent, &facts(&get), 1, u64::MAX), "{sent:?}");
        }
        assert!(p.allows(Sent::Nothing, &facts(&get), 1, 5000));
        assert!(!p.too_late(5000) && p.too_late(5001));
        // A clock that went back does not make the first attempt later.
        assert!(p.allows(Sent::Nothing, &facts(&get), 0, 0));
    }

    #[test]
    fn the_budget_never_goes_below_zero_nor_above_the_burst_under_many_threads() {
        let p = std::sync::Arc::new(open_plan());
        let spent = std::sync::Arc::new(AtomicU32::new(0));
        let threads: Vec<_> = (0..16)
            .map(|_| {
                let (p, spent) = (p.clone(), spent.clone());
                std::thread::spawn(move || {
                    while p.spend() {
                        spent.fetch_add(1, Ordering::Relaxed);
                    }
                })
            })
            .collect();
        for thread in threads {
            thread.join().unwrap();
        }
        // Exactly the burst, however the threads raced.
        assert_eq!(spent.load(Ordering::Relaxed), 10);
        assert_eq!(p.held(), 0);
        // Deposits and spends at the same time keep the books: what was
        // taken is at most the burst plus what was put in.
        let (put, took) = (
            std::sync::Arc::new(AtomicU32::new(0)),
            std::sync::Arc::new(AtomicU32::new(0)),
        );
        let threads: Vec<_> = (0..8)
            .map(|i| {
                let (p, put, took) = (p.clone(), put.clone(), took.clone());
                std::thread::spawn(move || {
                    for _ in 0..500 {
                        if i % 2 == 0 {
                            p.deposit();
                            put.fetch_add(p.deposit, Ordering::Relaxed);
                        } else if p.spend() {
                            took.fetch_add(TOKEN, Ordering::Relaxed);
                        }
                    }
                })
            })
            .collect();
        for thread in threads {
            thread.join().unwrap();
        }
        assert!(p.held() <= BURST * TOKEN);
        assert!(took.load(Ordering::Relaxed) <= put.load(Ordering::Relaxed));
        // The cap holds after any number of deposits.
        for _ in 0..1000 {
            p.deposit();
        }
        assert_eq!(p.held(), BURST * TOKEN);
    }

    #[test]
    fn a_plan_comes_only_from_a_retry_line_with_its_bounds() {
        use crate::upstream::model::tests::parse;
        let pool = |lines: &str| {
            let text = format!(
                "upstream name=\"app\" {{ endpoint \"10.20.0.1:80\"; endpoint \"10.20.0.2:80\"; {lines} }}"
            );
            parse(&text).unwrap().pools.remove(0)
        };
        assert!(Plan::of(&pool("")).is_none());
        let plan = Plan::of(&pool("retry")).unwrap();
        assert_eq!(plan.attempts, 2);
        assert_eq!(plan.held(), BURST * TOKEN);
        let plan = Plan::of(&pool("retry attempts=3 within=7 budget=20 timeouts=#true")).unwrap();
        assert_eq!(
            (plan.attempts, plan.within_ms, plan.deposit, plan.timeouts),
            (3, 7000, 20, true)
        );
        // No method line: PUT and DELETE stay out, and 502 and 504 as well.
        assert!(!plan.put && !plan.delete && plan.statuses == [false; 3]);
        let plan = Plan::of(&pool("retry; retry-method \"PUT\"; retry-status 502 504")).unwrap();
        assert!(plan.put && !plan.delete && plan.statuses == [true, false, true]);
        let get = http::Method::GET;
        let sure = |status| plan.allows(Sent::Status(status), &facts(&get), 1, 0);
        assert!(sure(502) && !sure(503) && sure(504));
    }
}
