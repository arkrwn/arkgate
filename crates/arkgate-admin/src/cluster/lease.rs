//! The lease of the leader. One process at a time does the work that must
//! not run twice: it reads the events of the proxies into the history,
//! delivers webhooks and counts alerts.
//!
//! `cluster/leader.json` holds who leads, the epoch of the lead and a beat
//! that the leader raises every two seconds. A process takes over when it
//! watched the same beat for ten seconds on its own monotonic clock, so a
//! wall clock that jumps or differs between hosts changes nothing.
//!
//! A leader that was paused must not write after another one took over.
//! Whoever writes holds a shared lock on `cluster/fence.lock` and has read
//! its own epoch in the lease file under that lock. A takeover needs the same
//! lock exclusively before it writes a new epoch. So a write that began
//! before the takeover is finished first, and a write after it finds another
//! epoch. A process that is paused in the middle of a write delays a
//! takeover until it goes on, which is the price of the guarantee.

use super::{Cluster, lock_file, plain, read_json};
use crate::Result;
use arkgate_state::file;
use serde::{Deserialize, Serialize};
use std::{fs::File, sync::Mutex, time::Duration, time::Instant};

/// A beat that did not change for this long makes the lead free.
const TAKEOVER: Duration = Duration::from_secs(10);
/// A leader that did not renew its lead for this long does not write. Less
/// than `TAKEOVER`, so it stops before another one starts.
const LEAD_FOR: Duration = Duration::from_secs(6);
/// How long a takeover waits for writes that are in flight.
const FENCE_WAIT: Duration = Duration::from_secs(3);
const MAX_LEASE: u64 = 1024;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Lease {
    pub id: String,
    pub epoch: u64,
    pub beat: u64,
}

#[derive(Default)]
pub(super) struct Lead {
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    /// The epoch that this process leads, and when it last renewed it.
    held: Option<(u64, Instant)>,
    /// The lease of another process and since when it has not changed.
    watched: Option<(Lease, Instant)>,
    /// Who leads, as the last read of the file said.
    current: Option<String>,
}

impl Lead {
    pub(super) fn current(&self) -> Option<String> {
        plain(self.state.lock()).current.clone()
    }
}

/// A shared hold on `fence.lock`. A leader writes while it has one.
pub struct Fence(#[allow(dead_code)] File);

impl Cluster {
    /// Whether this process leads and renewed its lead recently. Cheap, for
    /// loops that decide whether to work at all.
    pub fn leads(&self) -> bool {
        let state = plain(self.lead.state.lock());
        state.held.is_some_and(|(_, at)| at.elapsed() < LEAD_FOR)
    }

    /// The right to write what only the leader writes, or `None`. Keep the
    /// fence for the whole write.
    pub fn fence(&self) -> Option<Fence> {
        let epoch = {
            let state = plain(self.lead.state.lock());
            let (epoch, at) = state.held?;
            if at.elapsed() >= LEAD_FOR {
                return None;
            }
            epoch
        };
        let file = lock_file(&self.path("fence.lock"), false, Duration::from_secs(1)).ok()?;
        let lease: Lease = read_json(&self.path("leader.json"), MAX_LEASE).ok()??;
        (lease.id == self.id && lease.epoch == epoch).then_some(Fence(file))
    }

    /// One step of the lease. Returns whether this process became the leader
    /// in this step.
    pub(super) fn take_or_keep_lead(&self) -> Result<bool> {
        let _lease = lock_file(&self.path("leader.lock"), true, Duration::from_secs(5))?;
        let path = self.path("leader.json");
        let found: Option<Lease> = read_json(&path, MAX_LEASE)?;
        let (held, watched) = {
            let state = plain(self.lead.state.lock());
            (state.held, state.watched.clone())
        };
        let write = |lease: &Lease| -> Result<()> {
            Ok(file::replace(&path, &serde_json::to_vec(lease)?, 0o600)?)
        };
        // Mine, and nobody took it away.
        if let (Some(lease), Some((epoch, _))) = (&found, held)
            && lease.id == self.id
            && lease.epoch == epoch
        {
            let next = Lease {
                beat: lease.beat.wrapping_add(1),
                ..lease.clone()
            };
            write(&next)?;
            let mut state = plain(self.lead.state.lock());
            state.held = Some((epoch, Instant::now()));
            state.current = Some(self.id.clone());
            return Ok(false);
        }
        // Not mine, or I lost it.
        let free = match (&found, &watched) {
            (None, _) => true,
            (Some(lease), Some((old, since))) if lease == old => since.elapsed() >= TAKEOVER,
            _ => false,
        };
        {
            let mut state = plain(self.lead.state.lock());
            state.held = None;
            state.current = found.as_ref().map(|lease| lease.id.clone());
            match &found {
                Some(lease) if watched.as_ref().is_none_or(|(old, _)| old != lease) => {
                    state.watched = Some((lease.clone(), Instant::now()));
                }
                Some(_) => {}
                None => state.watched = None,
            }
        }
        if !free {
            return Ok(false);
        }
        // Writes of the old leader that began before this are finished when
        // the lock is mine. A later one finds the new epoch.
        let _fence = lock_file(&self.path("fence.lock"), true, FENCE_WAIT)?;
        let next = Lease {
            id: self.id.clone(),
            epoch: found.map_or(1, |lease| lease.epoch.wrapping_add(1)),
            beat: 0,
        };
        write(&next)?;
        let mut state = plain(self.lead.state.lock());
        state.held = Some((next.epoch, Instant::now()));
        state.watched = None;
        state.current = Some(self.id.clone());
        Ok(true)
    }
}
