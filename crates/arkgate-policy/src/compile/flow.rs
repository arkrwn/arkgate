//! The `flow` blocks of a policy: sequence flows.
//!
//! Everything here is a check of text that an operator wrote. The rule that
//! runs on a request is in `arkgate-flow`, and it trusts what this module
//! lets through: indices that exist, at most 32 steps, an entry step and no
//! step that can never run.
//!
//! A list beyond its bound is refused and only looked at up to the bound,
//! so the number of problems that one policy can produce is fixed.

use std::collections::{HashMap, HashSet};

use arkgate_config::model as m;
use arkgate_engine::ir::{self, Flow as Limits};
use sha2::{Digest, Sha256};

use super::{Compiler, mode, parse_duration_ms};

/// The longest name of a decoy upstream.
const MAX_DECOY_BYTES: usize = 128;

/// The largest coordinate of `at`.
const MAX_AT: u16 = 10_000;

/// 1 to 48 characters of `a-z`, `0-9` and `-`, starting with a letter: the
/// id becomes part of a cookie name and a metric label.
fn valid_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    bytes.len() <= Limits::MAX_ID_BYTES
        && bytes.first().is_some_and(u8::is_ascii_lowercase)
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

/// A text of the policy as a diagnostic shows it: in quotes, at most 48
/// characters of it, and with everything that is not printable escaped. A
/// valid id is shown as it is, so `flow "checkout"` names the block.
fn quoted(text: &str) -> String {
    let mut chars = text.chars();
    let head: String = chars.by_ref().take(Limits::MAX_ID_BYTES).collect();
    if chars.next().is_some() {
        format!("{head:?}...")
    } else {
        format!("{head:?}")
    }
}

/// The first 4 bytes of the SHA-256 over the id and the steps as a ticket
/// depends on them: also the pin, the names of the values and,
/// for each step, its gap and its values. Mode, `expires`, `reject`,
/// `strikes`, `decoy` and positions are not in it.
///
/// A flow that uses none of the second-stage nodes is hashed as it was before them,
/// so adding the nodes to the language changed no shape.
///
/// The `tries` of the steps are in it as well: the table keeps
/// the count of a step at the place that the steps with `tries` give it, so
/// a count is only right for the flow that it was counted under. `budget`,
/// the guards, `scope` and `on-store-error` are not in it. A flow without
/// `tries` is hashed as before.
fn shape(id: &str, steps: &[ir::FlowStep], pin: &[ir::KeyPart], names: &[String]) -> Option<u32> {
    let plain: Vec<_> = steps
        .iter()
        .map(|s| (&s.id, &s.route, &s.after, s.once, s.end, &s.success))
        .collect();
    let second = !pin.is_empty()
        || !names.is_empty()
        || steps
            .iter()
            .any(|s| s.gap_min_s.is_some() || s.gap_max_s.is_some() || !s.values.is_empty());
    let counted = steps.iter().any(|s| s.tries.is_some());
    let timed = || -> Vec<_> {
        steps
            .iter()
            .map(|s| (&s.gap_min_s, &s.gap_max_s, &s.values))
            .collect()
    };
    let canonical = if counted {
        let tries: Vec<_> = steps.iter().map(|s| s.tries).collect();
        serde_json::to_vec(&(id, plain, (pin, names, timed()), tries)).ok()?
    } else if second {
        serde_json::to_vec(&(id, plain, (pin, names, timed()))).ok()?
    } else {
        serde_json::to_vec(&(id, plain)).ok()?
    };
    let digest = Sha256::digest(&canonical);
    let head: [u8; 4] = digest.get(..4)?.try_into().ok()?;
    Some(u32::from_be_bytes(head))
}

/// Whether the steps of `set` include every step of `line`.
fn holds(line: &[u8], set: u32) -> bool {
    line.iter().all(|index| {
        1u32.checked_shl((*index).into())
            .is_some_and(|bit| set & bit != 0)
    })
}

impl Compiler<'_> {
    pub(super) fn flows(&mut self, policy: &m::Policy) -> Vec<ir::Flow> {
        if policy.flows.len() > Limits::MAX_FLOWS {
            let (most, found) = (Limits::MAX_FLOWS, policy.flows.len());
            self.error("flows", format!("at most {most} flows, found {found}"));
        }
        let routes: HashMap<&str, &m::Route> =
            (policy.routes.iter().map(|r| (r.id.as_str(), r))).collect();
        let mut ids = HashSet::new();
        // The route of a step, and the flow and the step that took it.
        let mut taken: HashMap<&str, (&str, &str)> = HashMap::new();
        let flows = policy.flows.iter().take(Limits::MAX_FLOWS);
        flows
            .map(|flow| {
                let at = format!("flow {}", quoted(&flow.id));
                if !valid_id(&flow.id) {
                    let message = "the id of a flow is 1 to 48 characters of a-z, 0-9 and -, starting with a letter";
                    self.error(&at, message);
                } else if !ids.insert(flow.id.as_str()) {
                    self.error(&at, "the flow id is used more than once");
                }
                self.flow(flow, &at, &routes, &mut taken)
            })
            .collect()
    }

    fn flow<'p>(
        &mut self,
        flow: &'p m::Flow,
        at: &str,
        routes: &HashMap<&str, &m::Route>,
        taken: &mut HashMap<&'p str, (&'p str, &'p str)>,
    ) -> ir::Flow {
        let expires_s = self.expires(&flow.expires, at);
        let status = flow
            .reject
            .as_ref()
            .map_or(Limits::DEFAULT_STATUS, |reject| {
                if !(400..=499).contains(&reject.status) {
                    let message = format!("reject status {} is outside 400 to 499", reject.status);
                    self.error(at, message);
                }
                reject.status
            });

        let pin = self.pin(flow, at);
        let strikes = self.strikes(flow, at);
        let decoy = self.decoy(flow, at);
        let names = self.value_names(flow, at);
        let (global, store_refuses) = self.scope(flow, at);
        let budget = self.budget(flow, at);

        let found = flow.steps.len();
        if found == 0 {
            self.error(at, "the flow has no step");
        } else if found > Limits::MAX_STEPS {
            let most = Limits::MAX_STEPS;
            self.error(at, format!("at most {most} steps in a flow, found {found}"));
        } else if flow.steps.iter().all(|step| !step.after.is_empty()) {
            let message = "the flow has no entry step: one step has to be without `after`";
            self.error(at, message);
        }

        // The first step of each id, and its bit in the set of complete
        // steps of a journey, which has 32 of them.
        let mut index: HashMap<&str, u8> = HashMap::new();
        let mut twice = HashSet::new();
        for (bit, step) in (0u8..).zip(flow.steps.iter().take(Limits::MAX_STEPS)) {
            if index.contains_key(step.id.as_str()) {
                twice.insert(bit);
            } else {
                index.insert(&step.id, bit);
            }
        }

        let mut steps = Vec::new();
        for (bit, step) in (0u8..).zip(flow.steps.iter().take(Limits::MAX_STEPS)) {
            let at = format!("{at} step {}", quoted(&step.id));
            if !valid_id(&step.id) {
                let message = "the id of a step is 1 to 48 characters of a-z, 0-9 and -, starting with a letter";
                self.error(&at, message);
            } else if twice.contains(&bit) {
                self.error(&at, "the step id is used more than once in this flow");
            }
            self.step_route(flow, step, &at, routes, taken);
            let (gap_min_s, gap_max_s) = self.gap(step, &at, expires_s);
            steps.push(ir::FlowStep {
                id: step.id.clone(),
                route: step.route.clone(),
                after: self.after(step, &at, &index),
                once: step.once,
                end: step.end,
                success: self.success(step, &at),
                gap_min_s,
                gap_max_s,
                values: self.step_values(step, &at, &names, routes.get(step.route.as_str())),
                tries: self.tries(step, &at),
            });
            if let Some(bad) = step.at.iter().flatten().find(|value| **value > MAX_AT) {
                self.error(&at, format!("`at` {bad} is outside 0 to {MAX_AT}"));
            }
            if step.once && step.after.is_empty() {
                let message = "`once` has no effect on an entry step: an entry step always passes";
                self.warning(&at, message);
            }
        }

        // With no entry step every step is out of reach, and one message
        // above says so.
        if steps.iter().any(|step| step.after.is_empty()) {
            let reached = reachable(&steps);
            for (bit, step) in (0u8..).zip(&steps) {
                if !holds(&[bit], reached) {
                    let at = format!("{at} step {}", quoted(&step.id));
                    self.error(&at, "the step cannot be reached from an entry step");
                }
            }
        }

        let counted = steps.iter().filter(|step| step.tries.is_some()).count();
        if counted > Limits::MAX_TRIES_STEPS {
            let most = Limits::MAX_TRIES_STEPS;
            let message = format!("at most {most} steps of a flow have `tries`, found {counted}");
            self.error(at, message);
        }
        let guards = self.guards(flow, at, routes);

        ir::Flow {
            id: flow.id.clone(),
            mode: mode(flow.mode),
            bind: match flow.bind {
                m::FlowBind::Ticket => ir::FlowBind::Ticket,
                m::FlowBind::Subject => ir::FlowBind::Subject,
            },
            carrier: match flow.carrier {
                m::FlowCarrier::Cookie => ir::FlowCarrier::Cookie,
                m::FlowCarrier::Header => ir::FlowCarrier::Header,
            },
            expires_s,
            status,
            shape: shape(&flow.id, &steps, &pin, &names).unwrap_or_else(|| {
                self.error(at, "the shape of the flow cannot be computed");
                0
            }),
            steps,
            pin,
            strikes,
            decoy,
            values: names,
            global,
            store_refuses,
            budget,
            guards,
        }
    }

    /// Whether the replicas share the journeys of the flow, and whether a
    /// step that the store counts is refused while the store is away.
    fn scope(&mut self, flow: &m::Flow, at: &str) -> (bool, bool) {
        let global = flow.scope == m::FlowScope::Global;
        if flow.on_store_error.is_some() && !global {
            let message = "`on-store-error` needs `scope \"global\"`: a local flow asks no store";
            self.error(at, message);
        }
        let refuses = flow.on_store_error == Some(m::FlowStoreError::Refuse);
        (global, global && refuses)
    }

    /// The requests of one journey that the flow forwards, 1 to 65535.
    fn budget(&mut self, flow: &m::Flow, at: &str) -> Option<u16> {
        let budget = flow.budget?;
        if budget == 0 {
            self.error(at, "`budget` 0 is outside 1 to 65535");
            return None;
        }
        Some(budget)
    }

    /// The requests of one journey that the flow forwards on a step, 1 to
    /// 255, and not on an entry step: an entry step always passes.
    fn tries(&mut self, step: &m::FlowStep, at: &str) -> Option<u8> {
        let tries = step.tries?;
        if step.after.is_empty() {
            let message = "`tries` is not allowed on an entry step: an entry step always passes";
            self.error(at, message);
            return None;
        }
        if tries == 0 {
            self.error(at, "`tries` 0 is outside 1 to 255");
            return None;
        }
        Some(tries)
    }

    /// The prefixes that the flow closes. A prefix is read as the prefix of
    /// a route is, and a route that stays open has to exist.
    fn guards(
        &mut self,
        flow: &m::Flow,
        at: &str,
        routes: &HashMap<&str, &m::Route>,
    ) -> Vec<ir::FlowGuard> {
        let found = flow.guards.len();
        if found > Limits::MAX_GUARDS {
            let most = Limits::MAX_GUARDS;
            self.error(at, format!("at most {most} `guard` nodes, found {found}"));
        }
        let mut guards = Vec::new();
        for guard in flow.guards.iter().take(Limits::MAX_GUARDS) {
            let at = format!("{at} guard {}", quoted(&guard.path_prefix));
            let prefix = &guard.path_prefix;
            if !prefix.starts_with('/')
                || prefix.len() > Limits::MAX_GUARD_PREFIX_BYTES
                || prefix.chars().any(char::is_control)
            {
                let most = Limits::MAX_GUARD_PREFIX_BYTES;
                let message = format!("`path-prefix` starts with `/` and has at most {most} bytes");
                self.error(&at, message);
            }
            if let Some(host) = &guard.host
                && (host.is_empty()
                    || host.len() > 253
                    || host.contains(['/', ' ', '@'])
                    || host.chars().any(char::is_control))
            {
                self.error(&at, format!("invalid host `{host}`"));
            }
            let found = guard.open.len();
            if found > Limits::MAX_GUARD_OPEN {
                let most = Limits::MAX_GUARD_OPEN;
                self.error(
                    &at,
                    format!("at most {most} routes in `open`, found {found}"),
                );
            }
            let mut open: Vec<String> = Vec::new();
            for route in guard.open.iter().take(Limits::MAX_GUARD_OPEN) {
                if !routes.contains_key(route.as_str()) {
                    let message = format!(
                        "`open` names the route {}, which the policy does not have",
                        quoted(route)
                    );
                    self.error(&at, message);
                } else if open.contains(route) {
                    let message =
                        format!("`open` names the route {} more than once", quoted(route));
                    self.error(&at, message);
                } else if flow.steps.iter().any(|step| &step.route == route) {
                    let message = format!(
                        "the route {} is a step of this flow and needs no `open`",
                        quoted(route)
                    );
                    self.warning(&at, message);
                }
                open.push(route.clone());
            }
            guards.push(ir::FlowGuard {
                prefix: prefix.clone(),
                // As the host of a route: a request host is compared in
                // lower case and without the dot at its end.
                host: guard.host.as_ref().map(|h| {
                    let host = h.to_ascii_lowercase();
                    host.strip_suffix('.').map(str::to_owned).unwrap_or(host)
                }),
                open,
            });
        }
        guards
    }

    /// The parts that tie a journey to its client: at most 3, and only the
    /// ones that a request has before any body is read.
    fn pin(&mut self, flow: &m::Flow, at: &str) -> Vec<ir::KeyPart> {
        let found = flow.pin.len();
        if found > Limits::MAX_PIN_PARTS {
            let most = Limits::MAX_PIN_PARTS;
            self.error(at, format!("at most {most} `pin` parts, found {found}"));
        }
        let location = format!("{at} pin");
        let mut parts = Vec::new();
        for part in flow.pin.iter().take(Limits::MAX_PIN_PARTS) {
            match part {
                m::KeyPart::ClientIp => parts.push(ir::KeyPart::ClientIp),
                m::KeyPart::ClientPrefix { v4, v6 } => {
                    if *v4 > 32 || *v6 > 128 {
                        self.error(&location, "prefix length is out of range");
                    }
                    parts.push(ir::KeyPart::ClientPrefix { v4: *v4, v6: *v6 });
                }
                m::KeyPart::Header(name) => {
                    let name = self.header_name(name, &location);
                    parts.push(ir::KeyPart::Header { name });
                }
                m::KeyPart::Host
                | m::KeyPart::Method
                | m::KeyPart::JwtSubject
                | m::KeyPart::Json { .. } => {
                    let message = "`pin` takes only client-ip, client-prefix and header";
                    self.error(&location, message);
                }
            }
        }
        parts
    }

    /// The strikes that lock a journey, 1 to 16.
    fn strikes(&mut self, flow: &m::Flow, at: &str) -> Option<u8> {
        let strikes = flow.strikes?;
        if (1..=Limits::MAX_STRIKES).contains(&strikes) {
            Some(strikes)
        } else {
            let most = Limits::MAX_STRIKES;
            self.error(at, format!("`strikes` {strikes} is outside 1 to {most}"));
            None
        }
    }

    /// The upstream that answers a refused request. Whether it exists and is
    /// a honeypot is a check of the process file, not of the policy.
    fn decoy(&mut self, flow: &m::Flow, at: &str) -> Option<String> {
        let decoy = flow.decoy.as_ref()?;
        if flow.reject.is_some() {
            self.error(at, "`decoy` and `reject` cannot be used together");
        }
        if decoy.is_empty() || decoy.len() > MAX_DECOY_BYTES || decoy.chars().any(char::is_control)
        {
            let message =
                format!("`decoy` is the name of an upstream, 1 to {MAX_DECOY_BYTES} bytes");
            self.error(at, message);
        }
        Some(decoy.clone())
    }

    /// The names of the values of the flow in the order of their first use:
    /// the index of a name is its slot. At most 2.
    fn value_names(&mut self, flow: &m::Flow, at: &str) -> Vec<String> {
        let mut names: Vec<String> = Vec::new();
        let mut over = false;
        let steps = flow.steps.iter().take(Limits::MAX_STEPS);
        for value in steps.flat_map(|step| step.values.iter().take(Limits::MAX_VALUES + 1)) {
            if names.contains(&value.name) {
                continue;
            }
            if names.len() >= Limits::MAX_VALUES {
                over = true;
            } else {
                if !valid_id(&value.name) {
                    let shown = quoted(&value.name);
                    let message = format!(
                        "the value name {shown} is 1 to 48 characters of a-z, 0-9 and -, starting with a letter"
                    );
                    self.error(at, message);
                }
                names.push(value.name.clone());
            }
        }
        if over {
            let most = Limits::MAX_VALUES;
            self.error(at, format!("a flow has at most {most} value names"));
        }
        names
    }

    /// The `value` nodes of a step as slots and sources.
    fn step_values(
        &mut self,
        step: &m::FlowStep,
        at: &str,
        names: &[String],
        route: Option<&&m::Route>,
    ) -> Vec<ir::FlowValue> {
        let found = step.values.len();
        if found > Limits::MAX_VALUES {
            let most = Limits::MAX_VALUES;
            self.error(
                at,
                format!("at most {most} `value` nodes in a step, found {found}"),
            );
        }
        let mut slots = HashSet::new();
        let mut values = Vec::new();
        for value in step.values.iter().take(Limits::MAX_VALUES) {
            let shown = quoted(&value.name);
            let location = format!("{at} value {shown}");
            // A name past the second is refused where the names are listed.
            let Some(slot) = names.iter().position(|name| *name == value.name) else {
                continue;
            };
            let Ok(slot) = u8::try_from(slot) else {
                continue;
            };
            if !slots.insert(slot) {
                self.error(&location, "the step has this value more than once");
                continue;
            }
            let from = match (&value.header, &value.json) {
                (Some(name), None) => ir::KeyPart::Header {
                    name: self.header_name(name, &location),
                },
                (None, Some(pointer)) => {
                    if route.is_some_and(|route| route.body.is_none()) {
                        let message = "a `json` value needs a route with a `body` section";
                        self.error(&location, message);
                    }
                    self.pointer(pointer, &location);
                    ir::KeyPart::Json {
                        pointer: pointer.clone(),
                        lowercase: false,
                        hash: false,
                    }
                }
                _ => {
                    self.error(&location, "a value has exactly one of `header` and `json`");
                    continue;
                }
            };
            values.push(ir::FlowValue { slot, from });
        }
        values
    }

    /// The `gap` of a step in whole seconds: `min` 1s to 1h, `max` 1s to 24h
    /// and not above `expires`, `min` below `max`, never on an entry step.
    fn gap(&mut self, step: &m::FlowStep, at: &str, expires_s: u32) -> (Option<u32>, Option<u32>) {
        let Some(gap) = &step.gap else {
            return (None, None);
        };
        let location = format!("{at} gap");
        if step.after.is_empty() {
            let message = "`gap` has no effect on an entry step: it has no step before it";
            self.error(&location, message);
        }
        if gap.min.is_none() && gap.max.is_none() {
            self.error(&location, "`gap` needs `min`, `max` or both");
        }
        let min = self.gap_seconds(
            gap.min.as_deref(),
            "min",
            &location,
            1,
            Limits::MAX_GAP_MIN_S,
        );
        let top = Limits::MAX_EXPIRES_S.min(expires_s.max(1));
        let max = self.gap_seconds(gap.max.as_deref(), "max", &location, 1, top);
        if let (Some(min), Some(max)) = (min, max)
            && min >= max
        {
            self.error(&location, "`min` has to be less than `max`");
        }
        (min, max)
    }

    fn gap_seconds(
        &mut self,
        text: Option<&str>,
        name: &str,
        location: &str,
        least: u32,
        most: u32,
    ) -> Option<u32> {
        let text = text?;
        let shown = quoted(text);
        let Ok(ms) = parse_duration_ms(text) else {
            let message = format!(
                "`{name}` {shown} is not a duration: use a whole number followed by s, m or h"
            );
            self.error(location, message);
            return None;
        };
        if ms % 1000 != 0 {
            self.error(
                location,
                format!("`{name}` {shown} is not in whole seconds"),
            );
            return None;
        }
        match u32::try_from(ms / 1000) {
            Ok(seconds) if (least..=most).contains(&seconds) => Some(seconds),
            _ => {
                let message = format!("`{name}` {shown} is outside {least}s to {most}s");
                self.error(location, message);
                None
            }
        }
    }

    /// The life of a journey in whole seconds, 10 seconds to 24 hours.
    fn expires(&mut self, text: &str, at: &str) -> u32 {
        let shown = quoted(text);
        let Ok(ms) = parse_duration_ms(text) else {
            let message = format!(
                "`expires` {shown} is not a duration of 10s to 24h: use a whole number followed by s, m or h"
            );
            self.error(at, message);
            return Limits::MIN_EXPIRES_S;
        };
        if ms % 1000 != 0 {
            self.error(at, format!("`expires` {shown} is not in whole seconds"));
        }
        match u32::try_from(ms / 1000) {
            Ok(s) if (Limits::MIN_EXPIRES_S..=Limits::MAX_EXPIRES_S).contains(&s) => s,
            _ => {
                self.error(at, format!("`expires` {shown} is outside 10s to 24h"));
                Limits::MIN_EXPIRES_S
            }
        }
    }

    /// The route of a step exists, belongs to no other step, names its
    /// method, and forwards one request and takes one answer of the upstream.
    fn step_route<'p>(
        &mut self,
        flow: &'p m::Flow,
        step: &'p m::FlowStep,
        at: &str,
        routes: &HashMap<&str, &m::Route>,
        taken: &mut HashMap<&'p str, (&'p str, &'p str)>,
    ) {
        let shown = quoted(&step.route);
        let Some(route) = routes.get(step.route.as_str()) else {
            self.error(at, format!("route {shown} does not exist"));
            return;
        };
        if let Some((other_flow, other_step)) = taken.get(step.route.as_str()) {
            let (other_flow, other_step) = (quoted(other_flow), quoted(other_step));
            let message = format!(
                "route {shown} is already step {other_step} of flow {other_flow}: a route is a step of at most one flow, and at most once"
            );
            self.error(at, message);
        } else {
            taken.insert(&step.route, (&flow.id, &step.id));
        }
        // A route without a method takes every method. Then a HEAD, an
        // OPTIONS or a GET that the application answers with a success
        // would complete the step, without the call that the step stands
        // for. A route that names several methods names each of them.
        if route.matcher.methods.is_empty() {
            let message = format!(
                "route {shown} matches every method: a step needs a route that names its method"
            );
            self.error(at, message);
        }
        for (set, node) in [
            (route.cache_response.is_some(), "cache-response"),
            (route.aggregate_response.is_some(), "aggregate-response"),
            (route.ws_message.is_some(), "ws-message"),
        ] {
            if set {
                let message = format!(
                    "route {shown} has `{node}`: a step needs a route that forwards one request and takes one answer of the upstream"
                );
                self.error(at, message);
            }
        }
    }

    /// The `after` lines of a step as indices, each line sorted and without
    /// a step twice, the lines in the order of the policy.
    fn after(&mut self, step: &m::FlowStep, at: &str, index: &HashMap<&str, u8>) -> Vec<Vec<u8>> {
        let found = step.after.len();
        if found > Limits::MAX_ALTERNATIVES {
            let most = Limits::MAX_ALTERNATIVES;
            let message = format!("at most {most} `after` lines in a step, found {found}");
            self.error(at, message);
        }
        let mut lines = Vec::new();
        for line in step.after.iter().take(Limits::MAX_ALTERNATIVES) {
            if line.is_empty() {
                self.error(at, "an `after` line names no step");
            } else if line.len() > Limits::MAX_REQUIRED {
                let (most, found) = (Limits::MAX_REQUIRED, line.len());
                let message = format!("at most {most} steps in an `after` line, found {found}");
                self.error(at, message);
            }
            let mut seen = HashSet::new();
            let mut indices = Vec::new();
            for name in line.iter().take(Limits::MAX_REQUIRED) {
                if !seen.insert(name.as_str()) {
                    let message = format!("`after` names {} twice in one line", quoted(name));
                    self.error(at, message);
                } else if *name == step.id {
                    self.error(at, "the step requires itself");
                } else if let Some(bit) = index.get(name.as_str()) {
                    indices.push(*bit);
                } else {
                    let name = quoted(name);
                    let message = format!("`after` names {name}, which is not a step of this flow");
                    self.error(at, message);
                }
            }
            indices.sort_unstable();
            indices.dedup();
            lines.push(indices);
        }
        lines
    }

    /// The statuses that complete a step, sorted and each of them once.
    fn success(&mut self, step: &m::FlowStep, at: &str) -> Vec<u16> {
        let found = step.success.len();
        if found > Limits::MAX_SUCCESS {
            let most = Limits::MAX_SUCCESS;
            self.error(
                at,
                format!("at most {most} `success` statuses, found {found}"),
            );
        }
        let listed = step.success.iter().copied();
        let mut success: Vec<u16> = listed.take(Limits::MAX_SUCCESS).collect();
        success.sort_unstable();
        success.dedup();
        for status in &success {
            if !(100..=599).contains(status) {
                let message = format!("success status {status} is outside 100 to 599");
                self.error(at, message);
            }
        }
        success
    }
}

/// The steps that a journey can complete, as the set of their bits. A step
/// is in reach when it is an entry step or when one of its lines has only
/// steps in reach: the fixed point of that. `steps` has at most 32 entries.
fn reachable(steps: &[ir::FlowStep]) -> u32 {
    let mut reached = 0u32;
    loop {
        let mut grown = reached;
        for (bit, step) in (0u32..).zip(steps) {
            if step.after.is_empty() || step.after.iter().any(|line| holds(line, reached)) {
                grown |= 1u32.checked_shl(bit).unwrap_or(0);
            }
        }
        if grown == reached {
            return reached;
        }
        reached = grown;
    }
}
