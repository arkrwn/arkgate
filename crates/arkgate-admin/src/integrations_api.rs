//! The routes of the destinations, see
//!
//! The permission is the one that webhooks need (`notify`), and so is the
//! rest of the rule: a change takes the password of the admin and writes the
//! entry of intent before it changes anything, and an access token can do
//! none of it, since these routes are not on the list of what a token may
//! call. No answer carries the address of a chat service or the value of the
//! header of a collector: they are given once, when the destination is made
//! or changed, and not given out again.

use super::{Answer, Api, Caller, Reply, Request, body, failed};
use crate::{accounts::Permission, destinations::Change};
use serde::Deserialize;
use serde_json::json;

/// A change of a destination. `password` is the one of the person who asks.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DestinationBody {
    #[serde(default)]
    password: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    header: Option<String>,
    #[serde(default)]
    value: Option<String>,
    #[serde(default)]
    format: Option<String>,
    #[serde(default)]
    channel: Option<String>,
    #[serde(default)]
    events: Option<Vec<String>>,
    #[serde(default)]
    enabled: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StreamBody {
    password: String,
    destinations: Vec<String>,
}

impl Api {
    pub(super) fn destinations_list(&self, caller: &Caller<'_>) -> Answer {
        caller.needs(
            Permission::Notify,
            "Only an admin can see the destinations.",
        )?;
        Ok(Reply::new(200, self.destinations.list().map_err(failed)?))
    }

    /// An admin creates, changes, tests or removes a destination that the
    /// web UI made. A syslog destination is in the process file and cannot
    /// be made or changed here, only tried.
    pub(super) fn change_destination(
        &self,
        request: &Request,
        caller: &Caller<'_>,
        id: Option<&str>,
        action: &str,
    ) -> Answer {
        caller.needs(Permission::Notify, "Only an admin can change destinations.")?;
        if caller.credential.is_none() {
            let message = "Only an account with a password of its own can change destinations.";
            return Err(Reply::error(403, message));
        }
        let given: DestinationBody = body(request)?;
        if id.is_some_and(|id| !self.destinations.has(id)) {
            return Err(Reply::error(404, "Not found."));
        }
        if matches!(action, "change" | "remove")
            && id.is_some_and(|id| !self.destinations.is_own(id))
        {
            let message = "A syslog destination is declared in the process file of the admin server. Change the file and restart.";
            return Err(Reply::error(422, message));
        }
        let change = Change {
            name: given.name,
            kind: given.kind,
            url: given.url,
            header: given.header,
            value: given.value,
            format: given.format,
            channel: given.channel,
            events: given.events,
            enabled: given.enabled,
        };
        let empty = change.name.is_none()
            && change.kind.is_none()
            && change.url.is_none()
            && change.header.is_none()
            && change.value.is_none()
            && change.format.is_none()
            && change.channel.is_none()
            && change.events.is_none();
        let fits = match action {
            "create" => change.kind.is_some() && change.enabled.is_none(),
            "change" => (!empty || change.enabled.is_some()) && change.kind.is_none(),
            _ => empty && change.enabled.is_none(),
        };
        if !fits {
            return Err(Reply::error(422, "This change takes other fields."));
        }
        if matches!(action, "create" | "change") {
            self.destinations
                .check(&change, id)
                .map_err(|message| Reply::error(422, &message))?;
        }
        let write = |action: &str, target: &str, detail: &str| {
            self.journal
                .write(&caller.name, Some(caller.peer), action, target, detail)
        };
        // A test message says nothing that the receiver does not get anyway.
        if action != "test" && !self.proves(caller, &given.password)? {
            write("destination-change-failed", id.unwrap_or_default(), "").map_err(failed)?;
            return Err(Reply::error(403, "Your password is wrong."));
        }
        // The address can be the secret, so only the kind is written down.
        let kind = change.kind.clone().unwrap_or_default();
        match (action, id) {
            ("create", _) => {
                let id = crate::random_hex(8).map_err(failed)?;
                write("destination-create", &id, &kind).map_err(failed)?;
                let made = self
                    .destinations
                    .create_as(id.clone(), change)
                    .map_err(failed);
                self.after(caller, "destination-create", &id, made)?;
                Ok(Reply::new(201, json!({ "id": id })))
            }
            ("change", Some(id)) => {
                // The names of the fields only, never a value or an address.
                let fields: Vec<&str> = [
                    ("name", change.name.is_some()),
                    ("url", change.url.is_some()),
                    ("header", change.header.is_some()),
                    ("value", change.value.is_some()),
                    ("format", change.format.is_some()),
                    ("channel", change.channel.is_some()),
                    ("events", change.events.is_some()),
                    ("enabled", change.enabled.is_some()),
                ]
                .into_iter()
                .filter_map(|(name, set)| set.then_some(name))
                .collect();
                write(
                    "destination-change",
                    id,
                    &format!("fields: {}", fields.join(" ")),
                )
                .map_err(failed)?;
                let done = self.destinations.change(id, change).map_err(failed);
                self.after(caller, "destination-change", id, done)?;
                Ok(Reply::new(200, json!({})))
            }
            ("remove", Some(id)) => {
                write("destination-remove", id, "").map_err(failed)?;
                let done = self.destinations.remove(id).map_err(failed);
                self.after(caller, "destination-remove", id, done)?;
                Ok(Reply::new(200, json!({})))
            }
            (_, Some(id)) => {
                write("destination-test", id, "").map_err(failed)?;
                let done = self.destinations.test(id).map_err(failed);
                self.after(caller, "destination-test", id, done)?;
                Ok(Reply::new(202, json!({})))
            }
            _ => Err(Reply::error(404, "Not found.")),
        }
    }

    /// An admin says which destinations get every entry of the audit log.
    pub(super) fn set_stream(&self, request: &Request, caller: &Caller<'_>) -> Answer {
        caller.needs(
            Permission::Notify,
            "Only an admin can change the audit stream.",
        )?;
        if caller.credential.is_none() {
            let message = "Only an account with a password of its own can change the audit stream.";
            return Err(Reply::error(403, message));
        }
        let given: StreamBody = body(request)?;
        let write = |action: &str, detail: &str| {
            self.journal
                .write(&caller.name, Some(caller.peer), action, "", detail)
        };
        // Checked before the password, so that the answer says what is wrong.
        let mut names = given.destinations.clone();
        names.sort();
        names.dedup();
        let known = |id: &String| self.destinations.has(id);
        if names.len() != given.destinations.len()
            || given.destinations.len() > crate::destinations::MAX_STREAM
            || !given.destinations.iter().all(known)
        {
            let message = "The audit stream names destinations that exist, each once.";
            return Err(Reply::error(422, message));
        }
        if !self.proves(caller, &given.password)? {
            write("destination-change-failed", "").map_err(failed)?;
            return Err(Reply::error(403, "Your password is wrong."));
        }
        let detail = format!(
            "{} destinations: {}",
            given.destinations.len(),
            given.destinations.join(" ")
        );
        write("destination-stream", &detail).map_err(failed)?;
        let done = self
            .destinations
            .set_stream(given.destinations)
            .map_err(|message| Reply::error(422, &message));
        self.after(caller, "destination-stream", "", done)?;
        Ok(Reply::new(200, json!({})))
    }
}
