//! Given objects: the `given` node of the `behavior` block, the
//! `gives` nodes of the routes and the `kind` of an `id`.
//!
//! The compiler brings the three together: every kind that a route asks
//! for is one that a route gives, and a route whose answers are read is
//! one whose answers come from the application for the client that asked.

use std::collections::BTreeSet;

use arkgate_config::model as m;
use arkgate_engine::given::{self as ir, Given as Limits};

use super::{Compiler, parse_duration_ms};

/// The name of a kind: small letters, digits and `-`, and a letter or a
/// digit first. It is a label of a metric and a word in a record.
fn name(text: &str) -> bool {
    let plain = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
    let rest = |byte: u8| plain(byte) || byte == b'-';
    let bytes = text.as_bytes();
    matches!(bytes.first(), Some(first) if plain(*first))
        && bytes.len() <= Limits::MAX_KIND
        && bytes.iter().all(|byte| rest(*byte))
}

impl Compiler<'_> {
    /// A number of the node within its bounds, or an error and the
    /// default.
    fn given_number(&mut self, found: Option<u32>, range: (u32, u32, u32), at: &str) -> u32 {
        let (low, high, default) = range;
        match found {
            None => default,
            Some(value) if (low..=high).contains(&value) => value,
            Some(value) => {
                self.error(at, format!("{value} is outside {low} to {high}"));
                default
            }
        }
    }

    /// Where a request says which session it is of, for the node at
    /// `at`.
    pub(super) fn holder(&mut self, holder: &m::BehaviorHolder, at: &str) -> Option<ir::Holder> {
        match (&holder.cookie, &holder.header) {
            (Some(cookie), None) => {
                let part = |byte: u8| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte);
                if cookie.is_empty() || cookie.len() > 64 || !cookie.bytes().all(part) {
                    let message = format!(
                        "`{cookie}`: the name of a cookie is 1 to 64 characters of A-Z, a-z, 0-9, `_`, `.` and `-`"
                    );
                    self.error(at, message);
                }
                Some(ir::Holder::Cookie(cookie.clone()))
            }
            (None, Some(header)) => {
                let header = self.header_name(header, at);
                if header.len() > 64 {
                    self.error(at, "the name of a header has at most 64 characters");
                }
                if header == "cookie" {
                    self.error(
                        at,
                        "name the cookie with `cookie`, and not the whole header",
                    );
                }
                Some(ir::Holder::Header(header))
            }
            _ => {
                self.error(at, "a holder has a `cookie` or a `header`, and not both");
                None
            }
        }
    }

    /// The node of the block, without its routes.
    fn given_node(&mut self, node: &m::BehaviorGiven) -> ir::Given {
        let at = "behavior.given";
        let keep_ticks = match node.keep.as_deref().map(parse_duration_ms) {
            None => Limits::DEFAULT_KEEP_TICKS,
            Some(Ok(ms)) => {
                let range = Limits::MIN_KEEP_TICKS..=Limits::MAX_KEEP_TICKS;
                match u32::try_from(ms / 100) {
                    Ok(ticks) if ms % 100 == 0 && range.contains(&ticks) => ticks,
                    _ => {
                        self.error(&format!("{at}.keep"), "`keep` is from 1m to 168h");
                        Limits::DEFAULT_KEEP_TICKS
                    }
                }
            }
            Some(Err(message)) => {
                self.error(&format!("{at}.keep"), message);
                Limits::DEFAULT_KEEP_TICKS
            }
        };
        let memory = (
            Limits::MIN_MEMORY_MIB,
            Limits::MAX_MEMORY_MIB,
            Limits::DEFAULT_MEMORY_MIB,
        );
        let memory = self.given_number(node.memory, memory, &format!("{at}.memory"));
        let bytes = (Limits::MIN_BYTES, Limits::MAX_BYTES, Limits::DEFAULT_BYTES);
        let max_bytes = self.given_number(node.max_bytes, bytes, &format!("{at}.max-bytes"));
        let holder = node.holder.as_ref();
        let holder = holder.and_then(|h| self.holder(h, "behavior.given.holder"));
        ir::Given {
            keep_ticks,
            // At most 1024 MiB of slots of 16 bytes: 2 to the power of 26.
            slots: memory * (1024 * 1024 / Limits::SLOT_BYTES as u32),
            max_bytes,
            kinds: Vec::new(),
            holder,
            routes: Vec::new(),
        }
    }

    pub(super) fn given(&mut self, policy: &m::Policy) -> Option<ir::Given> {
        let node = policy.behavior.as_ref().and_then(|b| b.given.as_ref());
        let mut given = node.map(|node| self.given_node(node));
        // What each route gives and asks for, by the names of the kinds.
        let (mut gave, mut asked) = (BTreeSet::new(), BTreeSet::new());
        let mut parts = Vec::new();
        for (index, route) in policy.routes.iter().enumerate() {
            let Some(behavior) = route.behavior.as_ref() else {
                continue;
            };
            let at = format!("routes[{}].behavior", route.id);
            let asks = behavior.id.as_ref().and_then(|id| id.kind.as_deref());
            if asks.is_none() && behavior.gives.is_empty() {
                continue;
            }
            if node.is_none() {
                let message = "the `behavior` block has no `given` node, so nothing remembers what an answer gave";
                self.error(&at, message);
            }
            if let Some(kind) = asks {
                if !name(kind) {
                    let message = "a kind has 1 to 32 small letters, digits and `-`, and starts with a letter or a digit";
                    self.error(&format!("{at}.id.kind"), message);
                }
                asked.insert(kind);
            }
            if behavior.gives.len() > Limits::MAX_GIVES {
                let message = format!("at most {} are allowed", Limits::MAX_GIVES);
                self.error(&format!("{at}.gives"), message);
            }
            // An answer is read when it comes from the application for
            // the client that asked, as JSON.
            let not_read = [
                (
                    route.cache_response.is_some(),
                    "cache-response",
                    "an answer from the cache is the same for everybody, so it gives nothing to one client",
                ),
                (
                    route.aggregate_response.is_some(),
                    "aggregate-response",
                    "the proxy makes the answer of an aggregate itself",
                ),
                (
                    route.grpc.is_some(),
                    "grpc",
                    "the answer of a call is no JSON document",
                ),
                (
                    route.ws_message.is_some(),
                    "ws-message",
                    "a WebSocket has no answer to read",
                ),
            ];
            if !behavior.gives.is_empty() {
                for (on, what, why) in not_read {
                    if on {
                        let message = format!("a route with `{what}` gives nothing: {why}");
                        self.error(&format!("{at}.gives"), message);
                    }
                }
            }
            let mut paths = Vec::new();
            for (place, gives) in behavior.gives.iter().enumerate() {
                let at = format!("{at}.gives[{place}]");
                if !name(&gives.kind) {
                    let message = "a kind has 1 to 32 small letters, digits and `-`, and starts with a letter or a digit";
                    self.error(&at, message);
                }
                let before = &behavior.gives[..place];
                if before.iter().any(|other| other == gives) {
                    self.error(&at, "the same place is named twice");
                }
                match ir::steps(&gives.json) {
                    Ok(path) => paths.push((gives.kind.as_str(), path)),
                    Err(message) => self.error(&format!("{at}.json"), message),
                }
                gave.insert(gives.kind.as_str());
            }
            parts.push((index, at, asks, paths));
        }
        for (_, at, asks, paths) in &parts {
            if let Some(kind) = asks.filter(|kind| !gave.contains(kind)) {
                let message = format!(
                    "no route gives objects of the kind \"{kind}\", so every one of them would be unknown: name the kind in a `gives` node"
                );
                self.error(&format!("{at}.id.kind"), message);
            }
            for (kind, _) in paths.iter().filter(|(kind, _)| !asked.contains(kind)) {
                let message = format!(
                    "no route asks for objects of the kind \"{kind}\": name it as the `kind` of an `id`, or nothing is checked against what this gives"
                );
                self.warning(&format!("{at}.gives"), message);
            }
        }
        let given = given.as_mut()?;
        if parts.is_empty() {
            let message =
                "no route has a `gives` node or an `id` with a `kind`, so the table stays empty";
            self.warning("behavior.given", message);
        }
        let kinds: Vec<&str> = gave.union(&asked).copied().collect();
        if kinds.len() > Limits::MAX_KINDS {
            let message = format!(
                "at most {} kinds are allowed, found {}",
                Limits::MAX_KINDS,
                kinds.len()
            );
            self.error("behavior.given", message);
        }
        if parts.len() > Limits::MAX_ROUTES {
            let message = format!(
                "at most {} routes give or ask, found {}",
                Limits::MAX_ROUTES,
                parts.len()
            );
            self.error("behavior.given", message);
        }
        // The names are sorted, so a kind is the place of its name.
        let place = |kind: &str| kinds.iter().position(|known| *known == kind);
        let place = |kind: &str| place(kind).and_then(|at| u8::try_from(at).ok());
        for (index, _, asks, paths) in &parts {
            let Ok(route) = u16::try_from(*index) else {
                continue;
            };
            let gives = paths.iter().filter_map(|(kind, path)| {
                let kind = place(kind)?;
                let path = path.clone();
                Some(ir::Gives { kind, path })
            });
            given.routes.push(ir::GivenRoute {
                route,
                asks: asks.and_then(place),
                gives: gives.take(Limits::MAX_GIVES).collect(),
            });
        }
        given.kinds = kinds.into_iter().map(str::to_owned).collect();
        Some(given.clone())
    }
}
