//! The signals, the scores and the stages: what one observation does to
//! the cell of its entity. See sections 6 to 8 of the ADR.
//!
//! **Determinism.** Everything is an integer and nothing reads a clock, so
//! the same observations in the same order give the same cells and the same
//! verdicts on every platform.
//!
//! **Cost.** One observation is one lookup in a shard, at most 4 window
//! updates, 2 set insertions, 3 signal tests, 3 score decays and 8 stage
//! steps per score. It hashes nothing, allocates nothing and has no loop
//! over anything that a client can make longer.
//!
//! **Time.** The tick of an observation only moves the clock of the shard.
//! The cell is updated at that clock, which never goes back, so an
//! observation with an older tick counts as one at the newest tick.
//!
//! Choices that the ADR leaves open:
//!
//! - A signal is tested at an observation that adds a sample to it: a
//!   failed login for the two login signals, a `404` or `405` for
//!   `enumeration`. Other requests of the entity do not make it fire again,
//!   so a burst inside one bucket contributes once.
//! - A distinct set spans one window per generation. It holds the values of
//!   the window and of up to one window before it, never fewer.
//! - The cooldown is one flag per signal: it has fired in the newest bucket
//!   of its own window. A sample in a later bucket clears the flag before it
//!   is counted, so no firing is lost however far apart two are.
//! - A stage has no `hold` yet and ends after [`MAX_HOLD`], the default of
//!   `max-hold`. Every change of a stage starts that time again.

use std::num::NonZeroU32;

use arkgate_engine::ReasonCode;
use arkgate_engine::ir;

use crate::cell::{AUTH, BOT, RECON, SCORES, SIGNALS};
use crate::{Cell, DistinctSet, Estimate, Hashed, Score, Shard, Tick, Window, window};

/// The longest that a stage lasts without a change: one hour.
pub const MAX_HOLD: Tick = 36_000;
/// The tag of the keyed hash of a client address, see [`crate::HashKey`].
pub const TAG_IP: u8 = 1;
/// The tag of the keyed hash of an account name.
pub const TAG_ACCOUNT: u8 = 2;
/// The tag of the keyed hash of a path.
pub const TAG_PATH: u8 = 3;

const _: () = assert!(ir::BehaviorScoreId::Auth as usize == AUTH);
const _: () = assert!(ir::BehaviorScoreId::Bot as usize == BOT);
const _: () = assert!(ir::BehaviorScoreId::Recon as usize == RECON);

/// How a login ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Login {
    Failure,
    Success,
}

/// What one request gave: classes and keyed hashes, never a name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Observation {
    pub now: Tick,
    pub login: Option<Login>,
    /// The account of a failed login on a route that names one.
    pub account: Option<Hashed>,
    /// The path, when the answer was `404` or `405`.
    pub not_found: Option<Hashed>,
}

impl Observation {
    /// Derives the classes as section 5 of the ADR does. `route` is the
    /// `behavior` node of the matched route, and `token_refused` says that
    /// the proxy answered `JWT_INVALID` itself. `upstream` says that the
    /// answer came from the upstream of the route: a local answer of the
    /// proxy is no sign-in success or failure, while a refused token is a
    /// failure on any route.
    pub fn of(
        now: Tick,
        route: Option<&ir::RouteBehavior>,
        status: u16,
        token_refused: bool,
        account: Option<Hashed>,
        path: Hashed,
        upstream: bool,
    ) -> Self {
        let on_login = route.filter(|node| node.role == ir::BehaviorRole::Login);
        // On a route that names the account, only a request that carried
        // one is a sign-in attempt. A page view on the same path is neither
        // a success nor a failure.
        let on_login = on_login.filter(|node| node.account.is_none() || account.is_some());
        let failed = upstream && on_login.is_some_and(|node| node.failure_status.contains(&status));
        let login = match on_login {
            _ if token_refused || failed => Some(Login::Failure),
            Some(_) if upstream && status < 400 => Some(Login::Success),
            _ => None,
        };
        Self {
            now,
            login,
            account: account.filter(|_| failed),
            not_found: matches!(status, 404 | 405).then_some(path),
        }
    }
}

/// One firing of a signal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fired {
    /// What it added to each of its scores: `weight * confidence / 100`.
    pub contribution: u8,
    /// 50, 75 or 100.
    pub confidence: u8,
    /// The samples in the window.
    pub samples: u32,
}

/// What an observation did. It is a record and never an action.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Verdict {
    /// By the order of [`ir::BehaviorSignalId`].
    pub fired: [Option<Fired>; SIGNALS],
    /// By the order of [`ir::BehaviorScoreId`], each from 0 to 1000.
    pub scores: [u16; SCORES],
    /// The stage of each score. Zero is no stage.
    pub levels: [u8; SCORES],
    /// The stage of each score before this observation, read under the same
    /// shard lock. A caller can count a stage entry without looking up the
    /// cell a second time.
    pub previous: [u8; SCORES],
    /// The table had no slot for the entity. The verdict is that of a new
    /// cell and nothing was kept. [`crate::Stats::refused`] counts it.
    pub refused: bool,
}

struct Signal {
    /// A bucket of the window.
    width: NonZeroU32,
    /// A generation of the distinct set.
    span: NonZeroU32,
    min: u32,
    distinct: u16,
    weight: u32,
}

/// A compiled `behavior` block, ready to take observations. It holds the
/// values that an observation reads, without borrowing the policy, and no
/// state of a client: that is in the cells. Build it once per table, not on
/// each request.
pub struct Analyzer {
    signals: [Option<Signal>; SIGNALS],
    scores: [Option<(NonZeroU32, Vec<ir::BehaviorStage>)>; SCORES],
}

fn ticks(value: u32) -> NonZeroU32 {
    NonZeroU32::new(value).unwrap_or(NonZeroU32::MIN)
}

impl Analyzer {
    /// Reads the block. The compiler has checked every value. One that it
    /// would refuse is clamped here and cannot panic. The stages are copied
    /// here, so the Analyzer can live beside the snapshot that it came from.
    pub fn new(policy: &ir::Behavior) -> Self {
        let mut out = Self {
            signals: [const { None }; SIGNALS],
            scores: [const { None }; SCORES],
        };
        for signal in &policy.signals {
            if let Some(slot) = out.signals.get_mut(signal.id as usize) {
                *slot = Some(Signal {
                    width: ticks(signal.window_ticks / window::BUCKETS as u32),
                    span: ticks(signal.window_ticks),
                    min: u32::from(signal.min_samples).max(1),
                    distinct: signal.distinct.unwrap_or(0),
                    weight: u32::from(signal.weight).min(ir::Behavior::MAX_WEIGHT),
                });
            }
        }
        for score in &policy.scores {
            if let Some(slot) = out.scores.get_mut(score.id as usize) {
                let stages = score.stages.len().min(ir::Behavior::MAX_STAGES);
                *slot = Some((
                    ticks(score.half_life_ticks),
                    score.stages[..stages].to_vec(),
                ));
            }
        }
        out
    }

    /// The reason code of stage `level` of a score, for a level above zero.
    pub fn reason(&self, score: usize, level: u8) -> Option<&ReasonCode> {
        let (_, stages) = self.scores.get(score)?.as_ref()?;
        Some(&stages.get(usize::from(level).checked_sub(1)?)?.reason)
    }

    /// Counts one observation of the entity `key` in its shard and says
    /// what it did. It never fails and never waits.
    pub fn observe(&self, shard: &mut Shard, key: Hashed, seen: &Observation) -> Verdict {
        let refused = shard.stats().refused;
        let mut verdict = shard.observe(key, seen.now, |cell| self.update(cell, seen));
        verdict.refused = shard.stats().refused != refused;
        verdict
    }

    fn update(&self, cell: &mut Cell, seen: &Observation) -> Verdict {
        let now = cell.touched();
        let previous = cell.levels.map(|level| level.level);
        let failed = seen.login == Some(Login::Failure);
        let [burst, stuffing, enumeration] = &self.signals;

        // A sample that opens a new bucket of its window ends the cooldown.
        let fresh = |window: &Window, signal: &Signal| window.newest() < now / signal.width;
        if let (Some(signal), true) = (burst, failed)
            && fresh(&cell.failures, signal)
        {
            cell.fired[0] = 0;
        }
        if let (Some(signal), true) = (stuffing, failed)
            && fresh(&cell.stuffing, signal)
        {
            cell.fired[1] = 0;
        }
        if let (Some(signal), true) = (enumeration, seen.not_found.is_some())
            && fresh(&cell.not_found, signal)
        {
            cell.fired[2] = 0;
        }

        // Count, and note which signals got a sample.
        if let Some(signal) = burst {
            match seen.login {
                Some(Login::Failure) => cell.failures.add(now, signal.width, 1),
                Some(Login::Success) => cell.successes.add(now, signal.width, 1),
                None => {}
            }
        }
        if let (Some(signal), true) = (stuffing, failed) {
            cell.stuffing.add(now, signal.width, 1);
            if let Some(account) = &seen.account {
                cell.accounts.insert(now, signal.span, account);
            }
        }
        if let (Some(signal), Some(path)) = (enumeration, &seen.not_found) {
            cell.not_found.add(now, signal.width, 1);
            cell.paths.insert(now, signal.span, path);
        }
        let sampled = [failed, failed, seen.not_found.is_some()];

        // The samples of each signal and whether its test holds.
        let many = |set: &DistinctSet, signal: &Signal| match set.estimate(now, signal.span) {
            Estimate::Count(count) => count >= signal.distinct,
            Estimate::Saturated => true,
        };
        let tests = [
            burst.as_ref().map(|signal| {
                let failures = cell.failures.sum(now, signal.width);
                let successes = cell.successes.sum(now, signal.width);
                (failures, failures >= 4 * successes)
            }),
            (stuffing.as_ref()).map(|signal| {
                let failures = cell.stuffing.sum(now, signal.width);
                (failures, many(&cell.accounts, signal))
            }),
            (enumeration.as_ref()).map(|signal| {
                let answers = cell.not_found.sum(now, signal.width);
                (answers, many(&cell.paths, signal))
            }),
        ];

        let mut verdict = Verdict {
            previous,
            ..Verdict::default()
        };
        let mut added = [0u16; SCORES];
        for (index, id) in ir::BehaviorSignalId::ALL.into_iter().enumerate() {
            let (Some(signal), Some((samples, true)), true) =
                (&self.signals[index], tests[index], sampled[index])
            else {
                continue;
            };
            // Cold start, and one contribution per bucket of the window.
            if samples < signal.min || cell.fired[index] != 0 {
                continue;
            }
            cell.fired[index] = 1;
            let confidence = match samples / signal.min {
                0 | 1 => 50,
                2 | 3 => 75,
                _ => 100,
            };
            // At most 100.
            let contribution = (signal.weight * confidence / 100) as u8;
            verdict.fired[index] = Some(Fired {
                contribution,
                confidence: confidence as u8,
                samples,
            });
            for score in id.scores() {
                added[*score as usize] += u16::from(contribution);
            }
        }

        for (index, plan) in self.scores.iter().enumerate() {
            let Some((half_life, stages)) = plan else {
                continue;
            };
            let elapsed = now.saturating_sub(cell.decayed[index]);
            let (score, used) = cell.scores[index].decay(elapsed, *half_life);
            cell.decayed[index] = cell.decayed[index].saturating_add(used);
            let mut score = score.add(added[index]);

            let level = &mut cell.levels[index];
            // A new policy can have fewer stages than the cell remembers.
            let mut at = usize::from(level.level).min(stages.len());
            let before = at;
            if at > 0 && now >= level.until {
                // The stage has lasted its longest: one down, whatever the score.
                score = Score::new(score.get().min(stages[at - 1].leave));
                at -= 1;
            }
            while at > 0 && score.get() <= stages[at - 1].leave {
                at -= 1;
            }
            while at < stages.len() && score.get() >= stages[at].enter.max(1) {
                at += 1;
            }
            if at != before || usize::from(level.level) != before {
                (level.entered, level.until) = (now, now.saturating_add(MAX_HOLD));
            }
            // At most 4.
            level.level = at as u8;
            cell.scores[index] = score;
            verdict.scores[index] = score.get();
            verdict.levels[index] = level.level;
        }
        verdict
    }
}

#[cfg(test)]
mod tests;
