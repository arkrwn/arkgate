//! The `behavior` block of a policy and the `behavior` node of a route.
//! See ADR 0051. Nothing in the proxy reads the result yet.

use std::ops::RangeInclusive;

use arkgate_config::model as m;
use arkgate_engine::decision::Mode;
use arkgate_engine::ir::{self, Behavior as Limits, BehaviorScoreId, BehaviorSignalId};

use super::{Compiler, parse_duration_ms};

/// The window, the samples and the distinct values of a signal that the
/// policy does not set: the table of section 6 of the ADR.
const fn defaults(id: BehaviorSignalId) -> (u32, u16, Option<u16>) {
    match id {
        BehaviorSignalId::AuthFailureBurst => (3_000, 10, None),
        BehaviorSignalId::CredentialStuffing => (6_000, 10, Some(5)),
        BehaviorSignalId::Enumeration => (3_000, 20, Some(15)),
    }
}

const fn signal_id(id: m::BehaviorSignalId) -> BehaviorSignalId {
    match id {
        m::BehaviorSignalId::AuthFailureBurst => BehaviorSignalId::AuthFailureBurst,
        m::BehaviorSignalId::CredentialStuffing => BehaviorSignalId::CredentialStuffing,
        m::BehaviorSignalId::Enumeration => BehaviorSignalId::Enumeration,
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
        let nodes = policy.routes.iter().filter(|r| r.behavior.is_some());
        self.at_most(nodes.count(), Limits::MAX_ROUTES, "behavior.routes");
        self.at_most(block.signals.len(), Limits::MAX_SIGNALS, "behavior.signals");
        self.at_most(block.scores.len(), Limits::MAX_SCORES, "behavior.scores");
        if block.signals.is_empty() {
            let message = "name at least one signal: a block without one observes nothing";
            self.error("behavior.signals", message);
        }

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
            let (window, samples, distinct) = defaults(id);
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

        let longest = signals.iter().map(|s| s.window_ticks).max();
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
        })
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
        let node = route.behavior.as_ref()?;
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
        Some(ir::RouteBehavior {
            role: match node.role {
                m::BehaviorRole::Login => ir::BehaviorRole::Login,
                m::BehaviorRole::Api => ir::BehaviorRole::Api,
            },
            account,
            failure_status,
        })
    }
}
