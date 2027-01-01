//! The weighted traffic split of a route. Experimental, off without a `split` block.
//!
//! A route names one upstream, and that name may be a split. The side is
//! chosen after every inspection and rule, so a split never changes what
//! is inspected, and it is recorded in the audit record and in a metric.
//! The choice is a keyed hash over the client address (or the verified JWT
//! subject), so one client stays on one side without a table. No header,
//! cookie, query or path enters it.
use super::{
    Trust,
    pools::Name,
    split::{Key, Split},
    stats::Stats,
};
use crate::{
    AuditRecord,
    config::{Added, Config, Target},
    snapshot::Result,
};
use openssl::{hash::MessageDigest, pkey::PKey, sign::Signer};
use serde::Serialize;
use std::{net::IpAddr, sync::Arc};

/// The `split` field of an audit record: the split, and the side that got
/// the request. Never an address.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SplitRecord {
    pub name: Name,
    pub target: Name,
    /// The chosen side had no usable endpoint and the request went to the
    /// first side.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub fallback: bool,
}

struct Side {
    upstream: Arc<str>,
    weight: u32,
}

struct Run {
    name: Arc<str>,
    key: Key,
    epoch: u32,
    sides: Vec<Side>,
    total: u64,
}

/// The splits of a process file.
#[derive(Default)]
pub struct Splits {
    runs: Vec<Run>,
    key: Option<PKey<openssl::pkey::Private>>,
    stats: Option<Arc<Stats>>,
}

impl Splits {
    pub fn of(config: &Config, stats: Option<Arc<Stats>>) -> Result<Self> {
        if config.splits.is_empty() {
            return Ok(Self::default());
        }
        // The key of the file, so that proxies with one file agree. Without
        // one, a random key of this process: an assignment then holds for
        // this process only, and a client cannot compute it in advance.
        let bytes = match &config.split_key {
            Some(path) => super::split::key_bytes("split-key", path)?,
            None => {
                let mut bytes = vec![0; 32];
                openssl::rand::rand_bytes(&mut bytes)?;
                bytes
            }
        };
        let run = |split: &Split| Run {
            name: split.name.as_str().into(),
            key: split.key,
            epoch: split.epoch,
            total: split.targets.iter().map(|t| u64::from(t.weight)).sum(),
            sides: split
                .targets
                .iter()
                .map(|t| Side {
                    upstream: t.upstream.as_str().into(),
                    weight: t.weight,
                })
                .collect(),
        };
        Ok(Self {
            runs: config.splits.iter().map(run).collect(),
            key: Some(PKey::hmac(&bytes)?),
            stats,
        })
    }

    fn get(&self, name: &str) -> Option<&Run> {
        self.runs.iter().find(|run| &*run.name == name)
    }

    /// The splits, for the gauges of their weights: name, then each side.
    pub fn weights(&self) -> impl Iterator<Item = (&str, impl Iterator<Item = (&str, u32)>)> {
        self.runs.iter().map(|run| {
            let sides = run.sides.iter().map(|s| (&*s.upstream, s.weight));
            (&*run.name, sides)
        })
    }

    /// The hash of a request, as a fraction of 2^64.
    fn point(&self, run: &Run, client: IpAddr, subject: Option<&[u8]>) -> Option<u64> {
        let key = self.key.as_ref()?;
        let mut signer = Signer::new(MessageDigest::sha256(), key).ok()?;
        signer.update(b"arkgate-split\0").ok()?;
        signer.update(&(run.name.len() as u64).to_be_bytes()).ok()?;
        signer.update(run.name.as_bytes()).ok()?;
        signer.update(&run.epoch.to_be_bytes()).ok()?;
        // `subject` falls back to the client address when the route has no
        // verified subject.
        match (run.key, subject) {
            (Key::Subject, Some(subject)) => {
                signer.update(&[1]).ok()?;
                signer.update(subject).ok()?;
            }
            _ => {
                signer.update(&[0]).ok()?;
                match client {
                    IpAddr::V4(v4) => signer.update(&v4.octets()).ok()?,
                    IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                        Some(v4) => signer.update(&v4.octets()).ok()?,
                        // The first 64 bits: a client holds a whole /64.
                        None => signer.update(v6.octets().get(..8)?).ok()?,
                    },
                }
            }
        }
        let mac = signer.sign_to_vec().ok()?;
        let mut first = [0; 8];
        first.copy_from_slice(mac.get(..8)?);
        Some(u64::from_be_bytes(first))
    }
}

/// The side that a point of the hash falls on. The first side holds the
/// start of the line, so that raising the weight of a later side moves
/// clients into it and none out of it. A side with weight 0 gets nothing.
fn side_of(sides: &[Side], total: u64, point: u64) -> Option<usize> {
    if total == 0 {
        return None;
    }
    let mut at = ((u128::from(point) * u128::from(total)) >> 64) as u64;
    for (index, side) in sides.iter().enumerate() {
        let weight = u64::from(side.weight);
        if at < weight {
            return Some(index);
        }
        at -= weight;
    }
    None
}

/// Called from the place that grants the upstream, for a route whose
/// upstream is a split: the first side stands in until `settle` chooses.
/// Writes the pending record into the audit record.
pub fn first_side(
    config: &Config,
    added: &[Added],
    name: &str,
    audit: &mut AuditRecord,
) -> Option<Target> {
    let split = config.splits.iter().find(|s| s.name == name)?;
    let first = split.targets.first()?;
    let target = config.peer_with(added, &first.upstream, false)?;
    audit.split = Some(SplitRecord {
        name: Name(split.name.as_str().into()),
        target: Name(first.upstream.as_str().into()),
        fallback: false,
    });
    Some(target)
}

/// Chooses the side for a request that `first_side` marked. Everything that
/// can refuse the request has run by now. The side is recorded in the audit
/// record and counted. A side with no usable endpoint hands its request to
/// the first side, and the first side never hands one on.
pub fn settle(
    trust: &Trust,
    config: &Config,
    added: &[Added],
    audit: &mut AuditRecord,
    target: &mut Option<Target>,
    subject: Option<&[u8]>,
) {
    let Some(record) = audit.split.as_ref() else {
        return;
    };
    if target.is_none() {
        return;
    }
    let splits = trust.splits();
    let Some(run) = splits.get(record.name.as_str()) else {
        return;
    };
    let chosen = splits
        .point(run, audit.client, subject)
        .and_then(|point| side_of(&run.sides, run.total, point))
        .and_then(|index| {
            let side = run.sides.get(index)?;
            let found = config.peer_with(added, &side.upstream, false)?;
            Some((index, side, found))
        });
    // Without a hash or a target the first side keeps the request, which is
    // the stable one by convention.
    let (side, found, fallback) = match chosen {
        Some((0, side, found)) => (side, found, false),
        Some((_, side, found)) if trust.usable(found) => (side, found, false),
        _ => {
            let Some(first) = run.sides.first() else {
                return;
            };
            let Some(found) = config.peer_with(added, &first.upstream, false) else {
                return;
            };
            (first, found, true)
        }
    };
    *target = Some(found);
    let result = if fallback { "fallback" } else { "assigned" };
    if let Some(stats) = &splits.stats {
        stats.split(&run.name, &side.upstream, result);
    }
    audit.split = Some(SplitRecord {
        name: Name(run.name.clone()),
        target: Name(side.upstream.clone()),
        fallback,
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sides(weights: &[u32]) -> Vec<Side> {
        weights
            .iter()
            .map(|&weight| Side {
                upstream: "x".into(),
                weight,
            })
            .collect()
    }

    #[test]
    fn a_later_side_that_grows_takes_clients_and_gives_none_up() {
        let (small, large) = (sides(&[95, 5]), sides(&[90, 10]));
        let mut moved_in = 0;
        for step in 0..1000u64 {
            let point = step * (u64::MAX / 1000);
            let before = side_of(&small, 100, point).unwrap();
            let after = side_of(&large, 100, point).unwrap();
            assert!(!(before == 1 && after == 0));
            moved_in += usize::from(before == 0 && after == 1);
        }
        assert!(moved_in > 0);
    }

    #[test]
    fn a_side_with_weight_zero_gets_nothing() {
        let zero = sides(&[10, 0, 10]);
        for step in 0..1000u64 {
            let point = step * (u64::MAX / 1000);
            assert_ne!(side_of(&zero, 20, point), Some(1));
        }
    }
}
