//! The part of the API that serves one state from more than one admin
//! process. Nothing here runs unless the process file says
//! `shared-state #true`.

use super::{Api, Reply};
use crate::{Result, accounts::Permission, cluster::Cluster, cluster::Turn};
use std::sync::Arc;

/// What the others may have changed, in the memory of this process. Each
/// file that tells is read again, and the files of accounts and groups are
/// read at every use anyway.
impl Api {
    pub(super) fn reload_shared(&self) -> Result<()> {
        self.policies.reload()?;
        self.tokens.reload()?;
        self.hooks.reload()?;
        self.destinations.reload()?;
        let days = self.runtime.read()?.history_days;
        self.history
            .keep_days(days.unwrap_or(self.file_history_days).into());
        Ok(())
    }

    pub(crate) fn cluster(&self) -> Option<&Arc<Cluster>> {
        self.cluster.as_ref()
    }

    /// The right to change the state, for a request that is allowed.
    pub(super) fn take_turn(&self) -> std::result::Result<Option<Turn<'_>>, Reply> {
        let Some(cluster) = &self.cluster else {
            return Ok(None);
        };
        cluster
            .change(|| self.reload_shared())
            .map(Some)
            .map_err(unavailable)
    }

    /// The change lock for a path that writes outside `handle`, such as the
    /// return of a sign-in with a provider. What it writes lives in tables
    /// with locks of their own, so the others need not reload.
    pub(crate) fn writing(&self, wait: Option<std::time::Duration>) -> Result<Option<Turn<'_>>> {
        let Some(cluster) = &self.cluster else {
            return Ok(None);
        };
        let mut turn = cluster.change_within(
            || self.reload_shared(),
            wait.unwrap_or(crate::cluster::WAIT),
        )?;
        turn.unchanged();
        Ok(Some(turn))
    }

    /// Reloads when another process changed something. For a path that
    /// reads before it goes through `handle`.
    pub(crate) fn sync(&self) -> std::result::Result<(), Reply> {
        match &self.cluster {
            Some(cluster) => cluster
                .refresh(|| self.reload_shared())
                .map_err(unavailable),
            None => Ok(()),
        }
    }
}

fn unavailable(error: Box<dyn std::error::Error + Send + Sync>) -> Reply {
    eprintln!("admin: the admin processes do not agree on the state: {error}");
    Reply::error(503, "The admin processes are busy. Try again in a moment.")
}

/// What a request does to the state that the processes share.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Class {
    /// Reads, or changes only tables that have a lock of their own: it does
    /// not take the lock of the cluster.
    Read,
    /// Changes something: it takes the lock of the cluster after the login,
    /// the origin and the request token passed, and the permission is there.
    Change,
}

/// One route of the router: its class and the permission that the caller
/// must hold. The router asks this table before it takes any lock, and a
/// test checks that the handlers refuse the same callers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Route {
    pub class: Class,
    pub needs: Option<Permission>,
}

/// Every route of the router in one place. A route that is not here is
/// answered with 404 before any lock, and the test of the routes fails for
/// each documented route that has no entry.
pub(super) fn route_of(method: &str, parts: &[&str]) -> Option<Route> {
    use Class::{Change, Read};
    let read = Route {
        class: Read,
        needs: None,
    };
    let change = |needs: Option<Permission>| Route {
        class: Change,
        needs,
    };
    let reading = |needs: Permission| Route {
        class: Read,
        needs: Some(needs),
    };
    Some(match (method, parts) {
        ("GET", ["openapi.json" | "tokens" | "session" | "sessions" | "roles" | "overview"]) => {
            read
        }
        ("GET", ["events" | "judgments" | "scores" | "policy" | "domains" | "versions"]) => read,
        ("GET", ["packs"]) => read,
        ("GET", ["proposals" | "audit"]) => read,
        ("GET", ["settings"]) => reading(Permission::Settings),
        ("GET", ["settings", "catalog" | "fleet" | "export"]) => reading(Permission::Settings),
        ("GET", ["accounts" | "groups" | "members"]) => reading(Permission::Accounts),
        ("GET", ["groups" | "members", _]) => reading(Permission::Accounts),
        ("GET", ["webhooks" | "destinations"]) => reading(Permission::Notify),
        ("GET", ["domains" | "versions" | "proposals", _]) => read,
        // Sign-in and sign-out change the tables of sessions and attempts.
        ("POST", ["session"]) | ("DELETE", ["session"]) => read,
        // Posts that read: a path or an address does not belong in a URL.
        ("POST", ["analytics" | "map"]) => read,
        ("POST", ["map", "live"]) => read,
        ("POST", ["policy", "check"])
        | ("POST", ["flows", "simulate" | "suggest"])
        | ("POST", ["behavior", "order"]) => reading(Permission::Propose),
        ("POST", ["tokens" | "password"]) => change(None),
        ("DELETE", ["tokens" | "sessions", _]) => change(None),
        ("POST", ["members" | "groups" | "accounts"]) => change(Some(Permission::Accounts)),
        ("POST", ["alerts" | "webhooks" | "destinations"]) => change(Some(Permission::Notify)),
        ("POST", ["destinations", "stream"]) => change(Some(Permission::Notify)),
        ("POST", ["proposals"]) => change(Some(Permission::Propose)),
        ("POST", ["settings", "history-days"]) => change(Some(Permission::Settings)),
        (
            "POST",
            [
                "members",
                _,
                "profile" | "disable" | "enable" | "force-change" | "reset-password" | "roles"
                | "remove" | "end-sessions" | "revoke-token",
            ],
        ) => change(Some(Permission::Accounts)),
        ("POST", ["groups", _, "change" | "remove"]) => change(Some(Permission::Accounts)),
        ("POST", ["groups", _, "members", "add" | "remove"]) => change(Some(Permission::Accounts)),
        ("POST", ["alerts", _, "change" | "remove"]) => change(Some(Permission::Notify)),
        ("POST", ["webhooks", _, "change" | "secret" | "remove" | "test"]) => {
            change(Some(Permission::Notify))
        }
        ("POST", ["destinations", _, "change" | "remove" | "test"]) => {
            change(Some(Permission::Notify))
        }
        ("POST", ["accounts", _, "roles" | "password" | "remove"]) => {
            change(Some(Permission::Accounts))
        }
        ("POST", ["proposals", _, "approve" | "reject"]) => change(Some(Permission::Approve)),
        ("POST", ["proposals", _, "withdraw"]) => change(None),
        _ => return None,
    })
}

/// The answer for a caller who lacks the permission of a route.
pub(super) fn denied(needs: Permission) -> &'static str {
    match needs {
        Permission::Read => "Sign in first.",
        Permission::Propose => "Only an editor can do this.",
        Permission::Approve => "Only an approver can do this.",
        Permission::Notify => "Only an admin can change webhooks and alerts.",
        Permission::Settings => "Only an admin can see or change the settings.",
        Permission::Accounts => "Only an admin can manage accounts and members.",
    }
}
