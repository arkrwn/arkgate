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
//! | `ip=<label>` | Required. The address |
//! | `net=<label>` | The network of the address. Counted when the policy has the entity `network` |
//! | `sub=<label>` | The subject of a verified token. Counted when the policy has the entity `subject` |
//! | `status=<number>` | Required. The status of the answer |
//! | `role=login`, `role=api` or `role=object` | The role of the route. Without it the route has no `behavior` node. A `login` route fails with `401` and `403` |
//! | `account=<label>` | The account name of the request |
//! | `id=<label>` | The object ID of a request on an `object` route. One of digits only is a number. `id=7+` with `times=3` is 7, 8 and 9 |
//! | `path=<label>` | The path. Defaults to `/` |
//! | `route=<number>` | The position of the route in the policy, for the order of the routes, and for the signals that count different routes. Without it the request is on no route of an order and on none that the block counts |
//! | `names=<label>,<label>` | The names of the query parameters of the request, for `parameter-probing`, at most 16 |
//! | `token=refused` | The proxy answered `JWT_INVALID` itself |
//! | `times=<n>` | Repeats the line, at most [`MAX_TIMES`] times |
//! | `step=<ticks>` | The time between two repetitions. Defaults to 0 |
//!
//! A label that ends in `*` gets the number of the repetition in its place,
//! from 0, so `account=user*` with `times=3` is three accounts. A route with
//! `route=3+` is the routes 3, 4 and 5 in turn. The answer of a line with
//! `role=api` or without a role counts for `access-probing` when its status
//! is `403`, and for `input-probing` when its status is one of the refusals
//! of what was sent. Lines are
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
//!
//! An observation gives one line for each entity of the policy that it
//! has, in the order address, network, subject. The line of a network
//! starts with `t=1800 net=<label>` and the line of a subject with
//! `t=1800 sub=<label>`. A policy that counts the address alone gives the
//! one line above.

use std::fmt::Write;
use std::num::NonZeroU32;

use arkgate_engine::ir;

use crate::signal::{
    TAG_ACCOUNT, TAG_IP, TAG_NAME, TAG_NETWORK, TAG_OBJECT, TAG_PATH, TAG_SUBJECT,
};
use crate::{Analyzer, HashKey, Names, Observation, Shard, Tick};

/// The key of every hash in a replay. It is public, so never use it for
/// anything but synthetic data.
pub const REPLAY_KEY: [u8; 32] = [0x51; 32];
/// The most repetitions of one line.
pub const MAX_TIMES: u32 = 100_000;
/// The most bytes of a label.
pub const MAX_LABEL: usize = 64;

const SIGNALS: [&str; 12] = [
    "auth-failure-burst",
    "credential-stuffing",
    "enumeration",
    "sequential-id",
    "object-probing",
    "object-spread",
    "identity-change",
    "unusual-order",
    "route-sweep",
    "input-probing",
    "access-probing",
    "parameter-probing",
];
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
        object: None,
    };
    let (login, api) = (node(ir::BehaviorRole::Login), node(ir::BehaviorRole::Api));
    let object = ir::RouteBehavior {
        object: Some(ir::BehaviorObjectId::Segment(1)),
        failure_status: Vec::new(),
        ..node(ir::BehaviorRole::Object)
    };
    let mut out = String::new();

    for (number, line) in input.lines().enumerate() {
        let fail = |what: &str| format!("line {}: {what}", number + 1);
        if line.trim().is_empty() || line.trim_start().starts_with('#') {
            continue;
        }
        let (mut tick, mut ip, mut status) = (None, None, None);
        let (mut route, mut account, mut path, mut refused) = (None, None, "/", false);
        let mut id = None;
        let mut place = None;
        let mut turns = false;
        let mut names = None;
        let (mut net, mut subject) = (None, None);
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
                "net" => net = Some(value),
                "sub" => subject = Some(value),
                "status" => status = Some(u16::try_from(number()?).map_err(|_| fail("status"))?),
                "role" => {
                    route = Some(match value {
                        "login" => &login,
                        "api" => &api,
                        "object" => &object,
                        _ => return Err(fail("role is login, api or object")),
                    });
                }
                "account" => account = Some(value),
                "id" => id = Some(value),
                "path" => path = value,
                "route" => {
                    // `3+` is one route further for each repetition.
                    let first = value.strip_suffix('+');
                    turns = first.is_some();
                    let number = first.unwrap_or(value).parse::<u16>();
                    place = Some(number.map_err(|_| fail("route"))?);
                }
                "names" => names = Some(value),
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
        let most = ir::BehaviorSignalId::MAX_NAMES;
        if names.is_some_and(|list| list.split(',').count() > most) {
            return Err(fail("names has at most 16"));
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
            // The ID of this repetition: `7+` counts up from 7, a label
            // with `*` is one name each, and anything else stays.
            let counted = id.and_then(|label| label.strip_suffix('+'));
            let text = match (id, counted.and_then(|stem| stem.parse::<u64>().ok())) {
                (_, Some(first)) => Some(first.saturating_add(u64::from(index)).to_string()),
                (Some(label), None) => Some(match label.strip_suffix('*') {
                    Some(stem) => format!("{stem}{index}"),
                    None => label.to_owned(),
                }),
                (None, None) => None,
            };
            let on_object = route.is_some_and(|node| node.role == ir::BehaviorRole::Object);
            let seen = match text.filter(|_| on_object) {
                Some(text) => {
                    let digits = text.len() <= 19 && text.bytes().all(|b| b.is_ascii_digit());
                    let number = digits.then(|| text.parse::<u64>().ok()).flatten();
                    let hashed = key.hash(TAG_OBJECT, &[&0u16.to_be_bytes(), text.as_bytes()]);
                    seen.with_object(hashed, number, 0, status, true)
                }
                None => seen,
            };
            let seen = match net {
                Some(label) => seen.from_network(hash(TAG_NETWORK, label)),
                None => seen,
            };
            let seen = match place {
                Some(route) if turns => {
                    seen.on_route(route.saturating_add(index.min(u32::from(u16::MAX)) as u16))
                }
                Some(route) => seen.on_route(route),
                None => seen,
            };
            let seen = match names {
                Some(list) => {
                    let labels = list.split(',').filter(|label| !label.is_empty());
                    seen.with_names(Names::of(labels.map(|label| hash(TAG_NAME, label))))
                }
                None => seen,
            };
            // One line for each entity of the policy that the line names.
            let entities = &policy.entities;
            let cells = [
                (entities.ip).then_some(("ip", ip, TAG_IP, ir::BehaviorEntity::Ip)),
                (net.filter(|_| entities.network.is_some()))
                    .map(|label| ("net", label, TAG_NETWORK, ir::BehaviorEntity::Network)),
                (subject.filter(|_| entities.subject))
                    .map(|label| ("sub", label, TAG_SUBJECT, ir::BehaviorEntity::Subject)),
            ];
            for (word, label, tag, entity) in cells.into_iter().flatten() {
                let verdict = analyzer.observe_as(&mut shard, hash(tag, label), &seen, entity);

                let _ = write!(out, "t={now} {word}={label} fired=");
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
    }
    Ok(out)
}

#[cfg(test)]
pub(crate) mod generate;
#[cfg(test)]
pub(crate) mod tests;
