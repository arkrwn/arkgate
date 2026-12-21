//! The replay driver: observations from a text, verdicts as a text.
//!
//! It runs the same code as a proxy will, on one [`Shard`] and with the
//! ticks of the text, so a file of observations and a file of the expected
//! verdicts pin the behaviour of a policy. The data is synthetic: the names
//! in a text are labels that are hashed with [`REPLAY_KEY`], which is fixed
//! and not a secret.
//!
//! # Input
//!
//! One observation per line, as `key=value` words in any order. Empty
//! lines and lines that start with `#` are skipped.
//!
//! | Word | Meaning |
//! | --- | --- |
//! | `t=<tick>` | Required. The time in ticks of 100 ms |
//! | `ip=<label>` | Required. The entity |
//! | `status=<number>` | Required. The status of the answer |
//! | `role=login` or `role=api` | The role of the route. Without it the route has no `behavior` node. A `login` route fails with `401` and `403` |
//! | `account=<label>` | The account name of the request |
//! | `path=<label>` | The path. Defaults to `/` |
//! | `token=refused` | The proxy answered `JWT_INVALID` itself |
//! | `times=<n>` | Repeats the line, at most [`MAX_TIMES`] times |
//! | `step=<ticks>` | The time between two repetitions. Defaults to 0 |
//!
//! A label that ends in `*` gets the number of the repetition in its place,
//! from 0, so `account=user*` with `times=3` is three accounts. Lines are
//! taken in the order of the text. Nothing sorts them, so a text can hold a
//! tick that goes back.
//!
//! # Output
//!
//! One line per observation:
//!
//! ```text
//! t=1800 ip=a fired=auth-failure-burst:30@50/10 auth=30/0 bot=0/0 recon=0/0 reasons=-
//! ```
//!
//! `fired` lists `signal:contribution@confidence/samples` or `-`. Each
//! score is `score/stage`. `reasons` lists the reason codes of the stages
//! above zero or `-`. ` refused` at the end says that the table had no slot.

use std::fmt::Write;
use std::num::NonZeroU32;

use arkgate_engine::ir;

use crate::signal::{TAG_ACCOUNT, TAG_IP, TAG_PATH};
use crate::{Analyzer, HashKey, Observation, Shard, Tick};

/// The key of every hash in a replay. It is public, so never use it for
/// anything but synthetic data.
pub const REPLAY_KEY: [u8; 32] = [0x51; 32];
/// The most repetitions of one line.
pub const MAX_TIMES: u32 = 100_000;
/// The most bytes of a label.
pub const MAX_LABEL: usize = 64;

const SIGNALS: [&str; 3] = ["auth-failure-burst", "credential-stuffing", "enumeration"];
const SCORES: [&str; 3] = ["auth", "bot", "recon"];

/// Replays `input` against `policy` on one shard of `capacity` cells and
/// returns the verdicts. An error names the line.
pub fn replay(policy: &ir::Behavior, capacity: usize, input: &str) -> Result<String, String> {
    let analyzer = Analyzer::new(policy);
    let idle = NonZeroU32::new(policy.idle_ticks).unwrap_or(NonZeroU32::MIN);
    let mut shard = Shard::new(capacity, idle);
    let key = HashKey::new(REPLAY_KEY);
    let node = |role| ir::RouteBehavior {
        role,
        account: None,
        failure_status: vec![401, 403],
    };
    let (login, api) = (node(ir::BehaviorRole::Login), node(ir::BehaviorRole::Api));
    let mut out = String::new();

    for (number, line) in input.lines().enumerate() {
        let fail = |what: &str| format!("line {}: {what}", number + 1);
        if line.trim().is_empty() || line.trim_start().starts_with('#') {
            continue;
        }
        let (mut tick, mut ip, mut status) = (None, None, None);
        let (mut route, mut account, mut path, mut refused) = (None, None, "/", false);
        let (mut times, mut step) = (1u32, 0u32);
        for word in line.split_whitespace() {
            let (name, value) = word.split_once('=').ok_or_else(|| fail("not key=value"))?;
            let number = || value.parse::<u32>().map_err(|_| fail("not a number"));
            if value.is_empty() || value.len() > MAX_LABEL {
                return Err(fail("a value has 1 to 64 bytes"));
            }
            match name {
                "t" => tick = Some(number()?),
                "ip" => ip = Some(value),
                "status" => status = Some(u16::try_from(number()?).map_err(|_| fail("status"))?),
                "role" => {
                    route = Some(match value {
                        "login" => &login,
                        "api" => &api,
                        _ => return Err(fail("role is login or api")),
                    });
                }
                "account" => account = Some(value),
                "path" => path = value,
                "token" if value == "refused" => refused = true,
                "times" => times = number()?,
                "step" => step = number()?,
                _ => return Err(fail("unknown word")),
            }
        }
        let (Some(tick), Some(ip), Some(status)) = (tick, ip, status) else {
            return Err(fail("t, ip and status are required"));
        };
        if times == 0 || times > MAX_TIMES {
            return Err(fail("times is from 1 to 100000"));
        }
        for index in 0..times {
            // A label that ends in `*` is one name per repetition.
            let hash = |tag: u8, label: &str| match label.strip_suffix('*') {
                Some(stem) => key.hash(tag, &[stem.as_bytes(), &index.to_be_bytes()]),
                None => key.hash(tag, &[label.as_bytes()]),
            };
            let now: Tick = tick.saturating_add(index.saturating_mul(step));
            let account = account.map(|label| hash(TAG_ACCOUNT, label));
            let seen = Observation::of(
                now,
                route,
                status,
                refused,
                account,
                hash(TAG_PATH, path),
                true,
            );
            let verdict = analyzer.observe(&mut shard, hash(TAG_IP, ip), &seen);

            let _ = write!(out, "t={now} ip={ip} fired=");
            let mut any = false;
            for (name, fired) in SIGNALS.iter().zip(verdict.fired) {
                if let Some(f) = fired {
                    let comma = if any { "," } else { "" };
                    let (c, p, n) = (f.contribution, f.confidence, f.samples);
                    let _ = write!(out, "{comma}{name}:{c}@{p}/{n}");
                    any = true;
                }
            }
            out.push_str(if any { "" } else { "-" });
            for (score, name) in SCORES.iter().enumerate() {
                let (value, level) = (verdict.scores[score], verdict.levels[score]);
                let _ = write!(out, " {name}={value}/{level}");
            }
            out.push_str(" reasons=");
            any = false;
            for (score, level) in verdict.levels.into_iter().enumerate() {
                if let Some(reason) = analyzer.reason(score, level) {
                    out.push_str(if any { "," } else { "" });
                    out.push_str(reason.as_str());
                    any = true;
                }
            }
            out.push_str(if any { "" } else { "-" });
            out.push_str(if verdict.refused { " refused\n" } else { "\n" });
        }
    }
    Ok(out)
}

#[cfg(test)]
pub(crate) mod generate;
#[cfg(test)]
pub(crate) mod tests;
