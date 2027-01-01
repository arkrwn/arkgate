//! The clients with the highest combined scores now.
//!
//! The answer is built from the recent events that the proxies hand over
//! on their metrics address, the way the Events page is. Nothing is stored
//! and no proxy is asked anything new. A proxy that has no `scoring` block
//! writes no `scoring` field, so the list is then empty.

use std::collections::HashMap;

use serde_json::{Value, json};

/// The most clients that the answer lists.
pub const MOST: usize = 50;
/// The longest text taken from an event.
const TEXT: usize = 64;
/// The most inputs that are listed for a client.
const INPUTS: usize = 12;

fn text(value: &Value) -> Option<String> {
    let text = value.as_str()?;
    Some(text.chars().take(TEXT).collect())
}

fn names(value: &Value) -> Vec<String> {
    value
        .as_array()
        .map(|list| list.iter().filter_map(text).take(INPUTS).collect())
        .unwrap_or_default()
}

/// One client as the newest event with a `scoring` field says.
struct Client {
    score: Option<u64>,
    stage: u64,
    action: Option<String>,
    reason: Option<String>,
    mode: Option<String>,
    fed: Vec<String>,
    enforced: bool,
    /// Whose stage stopped a request of the address, when it was not its
    /// own: `network` or `subject`.
    by: Option<String>,
    /// The score and the stage of the network of the address.
    network: Option<(u64, u64)>,
    seen: u64,
    replica: Option<String>,
}

/// `network` or `subject`, and nothing else.
fn held_by(value: Option<&Value>) -> Option<String> {
    let by = value?.as_str()?;
    matches!(by, "network" | "subject").then(|| by.to_owned())
}

/// The score and the stage of the `network` part of a record.
fn network_of(value: Option<&Value>) -> Option<(u64, u64)> {
    let part = value.filter(|part| part.is_object())?;
    let score = part.get("score").and_then(Value::as_u64)?.min(1000);
    let stage = part
        .get("stage")
        .and_then(Value::as_u64)
        .unwrap_or(0)
        .min(4);
    Some((score, stage))
}

/// `events` are newest first, as `Fleet::events` gives them. The newest
/// event of a client with a score wins. A request that a stage stopped has
/// no score, so it only sets the stage of a client that has none yet.
pub fn list(events: &[Value]) -> Value {
    let mut clients: HashMap<String, Client> = HashMap::new();
    for event in events {
        let Some(record) = event.get("scoring").filter(|r| r.is_object()) else {
            continue;
        };
        let Some(address) = event.get("client").and_then(text) else {
            continue;
        };
        let score = record
            .get("score")
            .and_then(Value::as_u64)
            .map(|s| s.min(1000));
        let stage = record
            .get("stage")
            .and_then(Value::as_u64)
            .unwrap_or(0)
            .min(4);
        let seen = event.get("timestamp").and_then(Value::as_u64).unwrap_or(0);
        let one = Client {
            score,
            stage,
            action: record.get("action").and_then(text),
            reason: record.get("reason").and_then(text),
            mode: record.get("mode").and_then(text),
            fed: names(&record["fed"]),
            enforced: record
                .get("enforced")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            by: held_by(record.get("by")),
            network: network_of(record.get("network")),
            seen,
            replica: event.get("replica").and_then(text),
        };
        match clients.get_mut(&address) {
            None => {
                // Bound the work: an address that is not among the first
                // few thousand is not listed.
                if clients.len() < 4096 {
                    clients.insert(address, one);
                }
            }
            Some(old) if old.score.is_none() && one.score.is_some() => {
                // The newer request was stopped by a stage: that stays
                // true beside the score of the request before it, with
                // what the stage did, why and when.
                let stage = old.stage.max(one.stage);
                let by = old.by.take();
                let enforced = old.enforced || one.enforced;
                let stopped = old.enforced.then(|| (old.action.take(), old.reason.take()));
                let (action, reason) = stopped.unwrap_or((one.action.clone(), one.reason.clone()));
                *old = Client {
                    stage,
                    by,
                    enforced,
                    action,
                    reason,
                    seen: old.seen.max(one.seen),
                    ..one
                };
            }
            Some(old) if old.score.is_some() && one.enforced => {
                old.enforced = true;
                old.by = old.by.take().or(one.by);
            }
            Some(_) => {}
        }
    }
    let mut ranked: Vec<(String, Client)> = clients.into_iter().collect();
    ranked.sort_by(|a, b| {
        let key = |c: &Client| (c.stage, c.score.unwrap_or(0), c.seen);
        key(&b.1).cmp(&key(&a.1)).then_with(|| a.0.cmp(&b.0))
    });
    let rows: Vec<Value> = ranked
        .into_iter()
        .take(MOST)
        .map(|(address, c)| {
            json!({
                "client": address,
                "score": c.score,
                "stage": c.stage,
                "action": c.action,
                "reason": c.reason,
                "mode": c.mode,
                "inputs": c.fed,
                "enforced": c.enforced,
                "by": c.by,
                "network": c.network.map(|(score, stage)| json!({"score": score, "stage": stage})),
                "seen": c.seen,
                "replica": c.replica,
            })
        })
        .collect();
    json!({ "clients": rows })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(client: &str, at: u64, scoring: Value) -> Value {
        json!({"client": client, "timestamp": at, "replica": "r1", "scoring": scoring})
    }

    fn row<'a>(list: &'a Value, client: &str) -> &'a Value {
        let rows = list["clients"].as_array().unwrap();
        rows.iter().find(|row| row["client"] == client).unwrap()
    }

    #[test]
    fn a_client_says_whose_stage_held_it_and_the_score_of_its_network() {
        // Newest first, as the fleet gives them.
        let events = [
            // Held by the stage of its network: no score of its own.
            event(
                "198.51.100.8",
                30,
                json!({"mode": "enforce", "stage": 1, "action": "block",
                "reason": "SCORE_BLOCK", "enforced": true, "by": "network"}),
            ),
            event(
                "198.51.100.8",
                20,
                json!({"mode": "enforce", "score": 0, "stage": 0,
                "network": {"score": 260, "stage": 1, "action": "block"}}),
            ),
            // Held by its subject after a scored request.
            event(
                "203.0.113.5",
                12,
                json!({"mode": "enforce", "stage": 1, "action": "block",
                "enforced": true, "by": "subject"}),
            ),
            event(
                "203.0.113.5",
                11,
                json!({"mode": "enforce", "score": 40, "stage": 0}),
            ),
            // A policy without the nodes.
            event(
                "192.0.2.1",
                5,
                json!({"mode": "shadow", "score": 135, "stage": 1,
                "action": "detect", "fed": ["rule-block"]}),
            ),
        ];
        let list = list(&events);
        let held = row(&list, "198.51.100.8");
        assert_eq!(held["by"], "network");
        assert_eq!(held["enforced"], true);
        // What the stage did to the newest request, and when that was.
        assert_eq!(
            (&held["action"], &held["reason"]),
            (&json!("block"), &json!("SCORE_BLOCK"))
        );
        assert_eq!(held["seen"], 30);
        assert_eq!(held["network"], json!({"score": 260, "stage": 1}));
        assert_eq!(held["score"], 0);
        assert_eq!(held["stage"], 1);
        let subject = row(&list, "203.0.113.5");
        assert_eq!(
            (&subject["by"], &subject["score"]),
            (&json!("subject"), &json!(40))
        );
        assert_eq!(subject["network"], Value::Null);
        let plain = row(&list, "192.0.2.1");
        assert_eq!(
            (&plain["by"], &plain["network"]),
            (&Value::Null, &Value::Null)
        );
        assert_eq!(plain["inputs"], json!(["rule-block"]));
    }

    #[test]
    fn only_the_two_known_kinds_and_bounded_numbers_are_taken_from_an_event() {
        let events = [
            event(
                "198.51.100.1",
                9,
                json!({"score": 10, "by": "<script>",
                "network": {"score": 999_999, "stage": 77}}),
            ),
            event(
                "198.51.100.2",
                9,
                json!({"score": 10, "by": 7, "network": "x"}),
            ),
            event(
                "198.51.100.3",
                9,
                json!({"score": 10, "by": "ip", "network": {"stage": 2}}),
            ),
        ];
        let list = list(&events);
        let first = row(&list, "198.51.100.1");
        assert_eq!(first["by"], Value::Null);
        assert_eq!(first["network"], json!({"score": 1000, "stage": 4}));
        for client in ["198.51.100.2", "198.51.100.3"] {
            let one = row(&list, client);
            assert_eq!((&one["by"], &one["network"]), (&Value::Null, &Value::Null));
        }
    }
}
