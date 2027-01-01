//! The `behavior` block of a policy and the `behavior` node of a route.

use std::collections::HashSet;
use std::ops::RangeInclusive;

use arkgate_config::model as m;
use arkgate_engine::decision::Mode;
use arkgate_engine::ir::{self, Behavior as Limits, BehaviorScoreId, BehaviorSignalId};

use super::{Compiler, parse_duration_ms};

/// The window, the samples and the distinct values of a signal that the
/// policy does not set: the table of section 6 of the design.
const fn defaults(id: BehaviorSignalId) -> (u32, u16, Option<u16>) {
    match id {
        BehaviorSignalId::AuthFailureBurst => (3_000, 10, None),
        BehaviorSignalId::CredentialStuffing => (6_000, 10, Some(5)),
        BehaviorSignalId::Enumeration => (3_000, 20, Some(15)),
        // 8 steps of one in 5 minutes, 20 refused or missing
        // objects over 10 IDs, 50 requests over 40 IDs.
        BehaviorSignalId::SequentialId => (3_000, 8, None),
        BehaviorSignalId::ObjectProbing => (3_000, 20, Some(10)),
        BehaviorSignalId::ObjectSpread => (3_000, 50, Some(40)),
        // One subject from 8 networks in an hour. The samples of
        // this signal are the networks, so its least is its `distinct`.
        BehaviorSignalId::IdentityChange => (36_000, 8, Some(8)),
        // 5 requests out of order in 10 minutes.
        BehaviorSignalId::UnusualOrder => (6_000, 5, None),
        // The routes of a sweep depend on the policy, see
        // `swept`: the number here only says that the signal counts some.
        BehaviorSignalId::RouteSweep => (6_000, 16, Some(SWEEP_LEAST)),
        // 15 refusals of what was sent over 3 routes in 5 minutes.
        BehaviorSignalId::InputProbing => (3_000, 15, Some(3)),
        // 10 answers 403 over 6 paths in 5 minutes.
        BehaviorSignalId::AccessProbing => (3_000, 10, Some(6)),
        // 40 names of query parameters, all different, in 10 minutes.
        BehaviorSignalId::ParameterProbing => (6_000, 40, Some(40)),
    }
}

/// The fewest routes of a sweep that the policy does not set.
const SWEEP_LEAST: u16 = 8;

/// The routes of `route-sweep` for a policy that counts `routes` of them
/// and does not say: three fifths of them, rounded up, and at least
/// [`SWEEP_LEAST`]. A visit uses a part of an application, and a client
/// that maps it uses most of it.
fn swept(routes: usize) -> u16 {
    let share = (routes * 3).div_ceil(5).min(Limits::MAX_ROUTES);
    (share as u16).max(SWEEP_LEAST)
}

/// The names of the routes that the order of the policy names, in any of
/// its places.
pub(super) fn ordered(policy: &m::Policy) -> HashSet<String> {
    let order = policy.behavior.as_ref().and_then(|b| b.order.as_ref());
    let Some(order) = order else {
        return HashSet::new();
    };
    let steps = order.after.iter();
    let named = steps.flat_map(|step| std::iter::once(&step.route).chain(&step.next));
    order.first.iter().chain(named).cloned().collect()
}

/// A fingerprint of the names of the routes of an order, in the order of
/// their places: FNV-1a over the names with a zero byte after each, folded
/// to 16 bits. It is never zero, which a cell reads as "no order yet".
fn order_mark<'a>(names: impl Iterator<Item = &'a str>) -> u16 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in names.flat_map(|name| name.bytes().chain(std::iter::once(0))) {
        hash = (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3);
    }
    let folded = (hash ^ (hash >> 16) ^ (hash >> 32) ^ (hash >> 48)) as u16;
    folded.max(1)
}

const fn signal_id(id: m::BehaviorSignalId) -> BehaviorSignalId {
    match id {
        m::BehaviorSignalId::AuthFailureBurst => BehaviorSignalId::AuthFailureBurst,
        m::BehaviorSignalId::CredentialStuffing => BehaviorSignalId::CredentialStuffing,
        m::BehaviorSignalId::Enumeration => BehaviorSignalId::Enumeration,
        m::BehaviorSignalId::SequentialId => BehaviorSignalId::SequentialId,
        m::BehaviorSignalId::ObjectProbing => BehaviorSignalId::ObjectProbing,
        m::BehaviorSignalId::ObjectSpread => BehaviorSignalId::ObjectSpread,
        m::BehaviorSignalId::IdentityChange => BehaviorSignalId::IdentityChange,
        m::BehaviorSignalId::UnusualOrder => BehaviorSignalId::UnusualOrder,
        m::BehaviorSignalId::RouteSweep => BehaviorSignalId::RouteSweep,
        m::BehaviorSignalId::InputProbing => BehaviorSignalId::InputProbing,
        m::BehaviorSignalId::AccessProbing => BehaviorSignalId::AccessProbing,
        m::BehaviorSignalId::ParameterProbing => BehaviorSignalId::ParameterProbing,
    }
}

const fn score_id(id: m::BehaviorScoreId) -> BehaviorScoreId {
    match id {
        m::BehaviorScoreId::Auth => BehaviorScoreId::Auth,
        m::BehaviorScoreId::Bot => BehaviorScoreId::Bot,
        m::BehaviorScoreId::Recon => BehaviorScoreId::Recon,
    }
}

/// The name of an identifier as the policy spells it.
fn name<T: serde::Serialize>(id: T) -> String {
    match serde_json::to_value(id) {
        Ok(serde_json::Value::String(name)) => name,
        _ => String::new(),
    }
}

impl Compiler<'_> {
    /// A number within `range`, or an error that says why and the low end.
    fn bounded(&mut self, value: u32, range: RangeInclusive<u32>, at: &str, why: &str) -> u32 {
        if range.contains(&value) {
            return value;
        }
        let (low, high) = (*range.start(), *range.end());
        self.error(at, format!("{value} is outside {low} to {high}: {why}"));
        low
    }

    /// A duration in whole ticks within `range`, or an error and the low end.
    fn ticks(&mut self, text: &str, range: RangeInclusive<u32>, at: &str, bounds: &str) -> u32 {
        let ms = match parse_duration_ms(text) {
            Ok(ms) => ms,
            Err(message) => {
                self.error(at, message);
                return *range.start();
            }
        };
        if ms % Limits::TICK_MS != 0 {
            self.error(at, format!("`{text}` is not a multiple of 100ms"));
        }
        match u32::try_from(ms / Limits::TICK_MS) {
            Ok(ticks) if range.contains(&ticks) => ticks,
            _ => {
                self.error(at, format!("`{text}` is outside {bounds}"));
                *range.start()
            }
        }
    }

    fn at_most(&mut self, found: usize, most: usize, at: &str) {
        if found > most {
            self.error(at, format!("at most {most}, found {found}"));
        }
    }

    pub(super) fn behavior(&mut self, policy: &m::Policy) -> Option<ir::Behavior> {
        let block = policy.behavior.as_ref()?;
        if block.mode == Some(m::Mode::Enforce) {
            self.error(
                "behavior.mode",
                "\"enforce\" is not available yet: nothing is enforced, so use \"shadow\"",
            );
        }
        let ordered = self.ordered.clone();
        let counted = |r: &m::Route| r.behavior.is_some() || ordered.contains(&r.id);
        let nodes = policy.routes.iter().filter(|r| counted(r)).count();
        self.at_most(nodes, Limits::MAX_ROUTES, "behavior.routes");
        self.at_most(block.signals.len(), Limits::MAX_SIGNALS, "behavior.signals");
        self.at_most(block.scores.len(), Limits::MAX_SCORES, "behavior.scores");
        if block.signals.is_empty() {
            let message = "name at least one signal: a block without one observes nothing";
            self.error("behavior.signals", message);
        }

        let entities = self.entities(&block.entities);
        let mut signals = Vec::new();
        for id in BehaviorSignalId::ALL {
            let mut named = block.signals.iter().filter(|s| signal_id(s.id) == id);
            let Some(signal) = named.next() else {
                continue;
            };
            let at = format!("behavior.signals[{}]", name(id));
            if named.next().is_some() {
                self.error(&at, "the signal is named more than once");
            }
            if id == BehaviorSignalId::UnusualOrder && block.order.is_none() {
                let message = "the signal counts requests that leave the order of the routes: the block needs an `order`";
                self.error(&at, message);
            }
            let networks = id == BehaviorSignalId::IdentityChange;
            if networks && !entities.subject {
                let message = "the signal counts the networks of a subject: name `entity \"subject\"` in the block";
                self.error(&at, message);
            }
            if networks && signal.min_samples.is_some() {
                let message = "this signal has no `min-samples`: its samples are the networks, so `distinct` is its least";
                self.error(&format!("{at}.min-samples"), message);
            }
            if id.one_client() && !entities.ip && !entities.subject {
                let message = "the signal is counted for an address or for a subject and never for a network: name `entity \"ip\"` or `entity \"subject\"`";
                self.error(&at, message);
            }
            let (window, samples, distinct) = defaults(id);
            // The routes of a sweep are a share of those that the block
            // counts, when the policy does not say.
            let distinct = match id {
                BehaviorSignalId::RouteSweep => Some(swept(nodes)),
                _ => distinct,
            };
            let window_ticks = signal.window.as_ref().map_or(window, |text| {
                let range = Limits::MIN_WINDOW_TICKS..=Limits::MAX_WINDOW_TICKS;
                self.ticks(text, range, &format!("{at}.window"), "1s to 24h")
            });
            let min_samples = signal.min_samples.map_or(samples, |value| {
                let why = "one bucket of a window counts no further";
                self.bounded(
                    value,
                    1..=Limits::MAX_SAMPLES,
                    &format!("{at}.min-samples"),
                    why,
                ) as u16
            });
            let distinct = match (distinct, signal.distinct) {
                (None, Some(_)) => {
                    let message = "this signal counts no distinct values";
                    self.error(&format!("{at}.distinct"), message);
                    None
                }
                (default, None) => default,
                (Some(_), Some(value)) => {
                    let why = "a set of 128 bits cannot tell higher counts from a full set";
                    let at = format!("{at}.distinct");
                    Some(self.bounded(value, 1..=Limits::MAX_DISTINCT, &at, why) as u16)
                }
            };
            // A signal that counts routes cannot count more of them than
            // the block counts: it would never fire.
            if let (true, Some(routes)) = (id.counts_routes(), distinct)
                && usize::from(routes) > nodes
            {
                let set = match signal.distinct {
                    Some(_) => String::new(),
                    None => format!(
                        ", and {routes} is what the signal needs when `distinct` is not set"
                    ),
                };
                let message = format!(
                    "the signal needs {routes} different routes and the block counts {nodes}: a route is counted when it has a `behavior` node{set}"
                );
                self.error(&format!("{at}.distinct"), message);
            }
            // One route is no sweep: every client asks for one.
            if id == BehaviorSignalId::RouteSweep && distinct.is_some_and(|routes| routes < 2) {
                let message = "1 is outside 2 to 64: every client asks for one route";
                self.error(&format!("{at}.distinct"), message);
            }
            // A subject is seen from one network at the least, so a test
            // for one network would hold for every subject.
            if networks && distinct == Some(1) {
                let message = "1 is outside 2 to 150: every subject has one network";
                self.error(&format!("{at}.distinct"), message);
            }
            let min_samples = match distinct {
                Some(distinct) if networks => distinct,
                _ => min_samples,
            };
            let why = "a weight is a share of 100";
            let weight_at = format!("{at}.weight");
            let weight = self.bounded(signal.weight, 0..=Limits::MAX_WEIGHT, &weight_at, why) as u8;
            signals.push(ir::BehaviorSignal {
                id,
                window_ticks,
                min_samples,
                distinct,
                weight,
            });
        }

        let mut scores = Vec::new();
        for id in BehaviorScoreId::ALL {
            let mut named = block.scores.iter().filter(|s| score_id(s.id) == id);
            let source = named.next();
            let at = format!("behavior.scores[{}]", name(id));
            if named.next().is_some() {
                self.error(&at, "the score is named more than once");
            }
            if !signals.iter().any(|s| s.id.scores().contains(&id)) {
                if source.is_some() {
                    self.error(&at, "no named signal feeds this score, so it stays at zero");
                }
                continue;
            }
            let half_life = source.and_then(|score| score.half_life.as_ref());
            scores.push(ir::BehaviorScore {
                id,
                half_life_ticks: half_life.map_or(Limits::DEFAULT_HALF_LIFE_TICKS, |text| {
                    let range = Limits::MIN_HALF_LIFE_TICKS..=Limits::MAX_HALF_LIFE_TICKS;
                    self.ticks(text, range, &format!("{at}.half-life"), "1m to 24h")
                }),
                stages: source.map_or_else(Vec::new, |score| self.stages(&score.stages, &at)),
            });
        }

        let order = block.order.as_ref().map(|order| {
            let counts = signals.iter().any(|s| s.id == BehaviorSignalId::UnusualOrder);
            if !counts {
                let message = "name the signal \"unusual-order\": an order without it counts nothing";
                self.error("behavior.order", message);
            }
            if !entities.ip && !entities.subject {
                let message = "an order is counted for an address or for a subject: name `entity \"ip\"` or `entity \"subject\"`";
                self.error("behavior.order", message);
            }
            self.order(policy, order)
        });
        // The routes that the block counts, for the signals that count
        // different ones.
        let routes: Vec<u16> = match signals.iter().any(|s| s.id.counts_routes()) {
            true => (policy.routes.iter().enumerate())
                .filter(|(_, route)| counted(route))
                .filter_map(|(at, _)| u16::try_from(at).ok())
                .take(Limits::MAX_ROUTES)
                .collect(),
            false => Vec::new(),
        };
        // A cell stays for as long as a visit can pause.
        let gap = order.as_ref().map(|order| order.gap_ticks);
        let longest = signals.iter().map(|s| s.window_ticks).chain(gap).max();
        Some(ir::Behavior {
            mode: Mode::Shadow,
            on_store_error: match block.on_store_error {
                m::BehaviorStoreError::Local => ir::BehaviorStoreError::Local,
                m::BehaviorStoreError::LocalFull => ir::BehaviorStoreError::LocalFull,
                m::BehaviorStoreError::Detect => ir::BehaviorStoreError::Detect,
            },
            on_error: match block.on_error {
                m::BehaviorError::Allow => ir::BehaviorError::Allow,
                m::BehaviorError::Route => ir::BehaviorError::Route,
            },
            signals,
            scores,
            // At most twice 24 hours, far below the wrap of the clock.
            idle_ticks: longest.unwrap_or(Limits::MIN_WINDOW_TICKS) * 2,
            entities,
            order,
            global: block.scope == m::FlowScope::Global,
            routes,
        })
    }

    /// The order of the routes. Every name is a route of the
    /// policy, and the place of a route is its rank among the routes of the
    /// order by their position in the policy.
    fn order(&mut self, policy: &m::Policy, order: &m::BehaviorOrder) -> ir::BehaviorOrder {
        let at = "behavior.order";
        let gap_ticks = order
            .gap
            .as_ref()
            .map_or(Limits::DEFAULT_ORDER_GAP_TICKS, |text| {
                let range = Limits::MIN_WINDOW_TICKS..=Limits::MAX_WINDOW_TICKS;
                self.ticks(text, range, &format!("{at}.gap"), "1s to 24h")
            });
        // A list names each route once, so none is longer than the routes
        // of an order. A longer one is refused before a name is looked up:
        // the work below is then bounded by 64 lists of 64 names.
        let most = Limits::MAX_ORDER_ROUTES;
        let longest = order.after.iter().map(|step| step.next.len()).max();
        let longest = longest.unwrap_or(0).max(order.first.len());
        if longest > most || order.after.len() > most {
            let found = longest.max(order.after.len());
            self.at_most(found, most, &format!("{at}.routes"));
            return ir::BehaviorOrder {
                gap_ticks,
                routes: Vec::new(),
                first: 0,
                after: Vec::new(),
                mark: 1,
            };
        }
        // The position of each named route, once.
        let position = |name: &str| policy.routes.iter().position(|route| route.id == name);
        let mut positions: Vec<usize> = Vec::new();
        let mut unknown: Vec<&str> = Vec::new();
        let steps = order.after.iter();
        let named = steps.flat_map(|step| std::iter::once(&step.route).chain(&step.next));
        for name in order.first.iter().chain(named) {
            match position(name) {
                Some(found) if !positions.contains(&found) => positions.push(found),
                Some(_) => {}
                None if !unknown.contains(&name.as_str()) => unknown.push(name),
                None => {}
            }
        }
        for name in unknown.iter().take(8) {
            self.error(at, format!("\"{name}\" is no route of the policy"));
        }
        self.at_most(
            positions.len(),
            Limits::MAX_ORDER_ROUTES,
            &format!("{at}.routes"),
        );
        positions.sort_unstable();
        positions.truncate(Limits::MAX_ORDER_ROUTES);
        let place = |name: &str| position(name).and_then(|at| positions.binary_search(&at).ok());

        if order.first.is_empty() {
            let message = "name at least one route that a visit starts with, in `first`";
            self.error(&format!("{at}.first"), message);
        }
        let mut first = 0u64;
        for name in &order.first {
            let Some(found) = place(name) else { continue };
            if first & (1 << found) != 0 {
                let message = format!("\"{name}\" is named more than once");
                self.error(&format!("{at}.first"), message);
            }
            first |= 1 << found;
        }
        let mut after = vec![0u64; positions.len()];
        let mut seen = 0u64;
        for step in &order.after {
            let at = format!("{at}.after[{}]", step.route);
            let Some(from) = place(&step.route) else {
                continue;
            };
            if seen & (1 << from) != 0 {
                self.error(&at, "the route has more than one `after`");
            }
            seen |= 1 << from;
            if step.next.is_empty() {
                self.error(&at, "name at least one route that follows it");
            }
            for name in &step.next {
                let Some(to) = place(name) else { continue };
                if after[from] & (1 << to) != 0 {
                    self.error(&at, format!("\"{name}\" is named more than once"));
                }
                after[from] |= 1 << to;
            }
        }
        // A route that nothing else leads to is out of order at every
        // request that does not follow one on itself.
        let rows = after.iter().enumerate();
        let reached = rows.fold(first, |all, (from, row)| all | (row & !(1 << from)));
        for (found, at_policy) in positions.iter().enumerate() {
            if reached & (1 << found) == 0 && unknown.is_empty() {
                let name = &policy.routes[*at_policy].id;
                let message = format!(
                    "no visit starts with \"{name}\" and it follows no other route, so a request on it is out of order"
                );
                self.warning(at, message);
            }
        }
        let names = positions.iter().map(|at| policy.routes[*at].id.as_str());
        ir::BehaviorOrder {
            gap_ticks,
            mark: order_mark(names),
            routes: positions
                .iter()
                .map(|at| (*at).min(usize::from(u16::MAX)) as u16)
                .collect(),
            first,
            after,
        }
    }

    /// Whom the layer counts. A block that names no entity counts the
    /// address alone.
    fn entities(&mut self, named: &[m::BehaviorEntity]) -> ir::BehaviorEntities {
        if named.is_empty() {
            return ir::BehaviorEntities::default();
        }
        let mut out = ir::BehaviorEntities {
            ip: false,
            network: None,
            subject: false,
        };
        // There are three kinds, and each is named once. A longer list is
        // one problem and not one for each entry.
        const KINDS: usize = 3;
        self.at_most(named.len(), KINDS, "behavior.entities");
        for (index, entity) in named.iter().take(KINDS + 1).enumerate() {
            let at = format!("behavior.entities[{index}]");
            let again = match entity.kind {
                m::BehaviorEntityKind::Ip => std::mem::replace(&mut out.ip, true),
                m::BehaviorEntityKind::Subject => std::mem::replace(&mut out.subject, true),
                m::BehaviorEntityKind::Network => {
                    let factor = entity.factor.unwrap_or(Limits::DEFAULT_NETWORK_FACTOR);
                    let why = "a network needs that many times the samples of one address";
                    let range = 1..=Limits::MAX_NETWORK_FACTOR;
                    let factor = self.bounded(factor, range, &format!("{at}.factor"), why);
                    out.network.replace(factor as u8).is_some()
                }
            };
            if again {
                self.error(&at, "the entity is named more than once");
            }
            if entity.factor.is_some() && entity.kind != m::BehaviorEntityKind::Network {
                let message = "`factor` has a meaning for \"network\" only";
                self.error(&format!("{at}.factor"), message);
            }
        }
        out
    }

    fn stages(&mut self, stages: &[m::BehaviorStage], at: &str) -> Vec<ir::BehaviorStage> {
        self.at_most(stages.len(), Limits::MAX_STAGES, &format!("{at}.stages"));
        let (mut below, mut left) = (0, None);
        let stages = stages.iter().take(Limits::MAX_STAGES).enumerate();
        let compile = |(index, stage): (usize, &m::BehaviorStage)| {
            let at = format!("{at}.stages[{index}]");
            let why = "a score is from 0 to 1000 and a stage needs one above 0";
            let enter = self.bounded(
                stage.enter,
                1..=Limits::MAX_SCORE,
                &format!("{at}.enter"),
                why,
            );
            if enter <= below {
                self.error(
                    &format!("{at}.enter"),
                    "a stage enters above the stage before it",
                );
            }
            below = enter;
            if stage.leave > enter / 2 {
                self.error(&format!("{at}.leave"), "`leave` is at most half of `enter`");
            }
            // Otherwise a client could stay in a stage with a score at
            // which it has already left the stage below.
            if left.is_some_and(|before| stage.leave <= before) {
                let message = "a stage leaves above the stage before it";
                self.error(&format!("{at}.leave"), message);
            }
            left = Some(stage.leave);
            ir::BehaviorStage {
                enter: enter as u16,
                leave: stage.leave.min(enter / 2) as u16,
                action: match stage.action.kind {
                    m::BehaviorActionKind::Detect => ir::BehaviorAction::Detect,
                },
                reason: self.reason(&stage.action.reason, &format!("{at}.action")),
            }
        };
        stages.map(compile).collect()
    }

    pub(super) fn route_behavior(
        &mut self,
        route: &m::Route,
        at: &str,
    ) -> Option<ir::RouteBehavior> {
        let Some(node) = route.behavior.as_ref() else {
            // A route of the order is counted as one with the role `api`.
            return self.ordered.contains(&route.id).then(|| ir::RouteBehavior {
                role: ir::BehaviorRole::Api,
                account: None,
                failure_status: Vec::new(),
                object: None,
            });
        };
        if !self.has_behavior {
            self.error(at, "the policy has no top level `behavior` block");
        }
        let login = node.role == m::BehaviorRole::Login;
        if login && route.matcher.methods.is_empty() {
            self.error(
                at,
                "a route with the role \"login\" needs a `method`, or a page view counts as a sign-in",
            );
        }
        let account = node.account.as_ref().map(|account| {
            let at = format!("{at}.account");
            if !login {
                self.error(&at, "only a route with the role \"login\" has an account");
            }
            if route.body.is_none() {
                self.error(
                    &at,
                    "the route has no `body` section to read the account from",
                );
            }
            let pointer = &account.json;
            self.pointer(pointer, &at);
            if pointer.is_empty() || pointer.len() > Limits::MAX_POINTER_BYTES {
                self.error(&at, "a JSON Pointer of 1 to 256 bytes is needed");
            }
            if pointer.chars().any(char::is_control) {
                self.error(&at, "a JSON Pointer has no control characters");
            }
            ir::BehaviorAccount {
                pointer: pointer.clone(),
                lowercase: account.lowercase,
            }
        });
        if login && account.is_none() {
            self.warning(
                at,
                "a login route without an account node cannot fire credential-stuffing",
            );
        }
        let at = format!("{at}.failure-status");
        if !login && !node.failure_status.is_empty() {
            self.error(
                &at,
                "only a route with the role \"login\" has failure statuses",
            );
        }
        self.at_most(node.failure_status.len(), Limits::MAX_FAILURE_STATUSES, &at);
        let listed = node.failure_status.iter().copied();
        let mut failure_status: Vec<u16> = listed.take(Limits::MAX_FAILURE_STATUSES).collect();
        for status in &failure_status {
            self.status(*status, 400..=599, &at);
        }
        failure_status.sort_unstable();
        if failure_status.windows(2).any(|pair| pair[0] == pair[1]) {
            self.error(&at, "a status is listed twice");
        }
        if login && failure_status.is_empty() {
            failure_status = vec![401, 403];
        }
        let object = self.object_id(node, at.trim_end_matches(".failure-status"));
        Some(ir::RouteBehavior {
            role: match node.role {
                m::BehaviorRole::Login => ir::BehaviorRole::Login,
                m::BehaviorRole::Api => ir::BehaviorRole::Api,
                m::BehaviorRole::Object => ir::BehaviorRole::Object,
            },
            account,
            failure_status,
            object,
        })
    }

    /// The place of the object ID of a route with the role `object`: one
    /// segment of the path or one query parameter, and nothing else.
    fn object_id(&mut self, node: &m::RouteBehavior, at: &str) -> Option<ir::BehaviorObjectId> {
        let object = node.role == m::BehaviorRole::Object;
        let at = format!("{at}.id");
        let Some(id) = &node.id else {
            if object {
                self.error(
                    &at,
                    "a route with the role \"object\" needs an `id` with a `segment` or a `query`",
                );
            }
            return None;
        };
        if !object {
            self.error(&at, "only a route with the role \"object\" has an id");
        }
        match (id.segment, &id.query) {
            (Some(segment), None) => {
                let why = "a segment of the path, counted from 1";
                let segment = self.bounded(segment, 1..=Limits::MAX_ID_SEGMENT, &at, why);
                Some(ir::BehaviorObjectId::Segment(segment as u8))
            }
            (None, Some(query)) => {
                let plain = query.bytes().all(|b| (0x21..=0x7e).contains(&b));
                if query.is_empty() || query.len() > Limits::MAX_ID_QUERY_BYTES || !plain {
                    self.error(
                        &at,
                        "the name of a query parameter is 1 to 64 visible ASCII bytes",
                    );
                }
                Some(ir::BehaviorObjectId::Query(query.clone()))
            }
            _ => {
                self.error(&at, "an id has a `segment` or a `query`, and not both");
                None
            }
        }
    }
}
