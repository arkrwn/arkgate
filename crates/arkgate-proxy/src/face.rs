//! One face for the refusals of the proxy.
//!
//! Without the `answers` block each refusal has the status of what refused
//! it, an empty body, and it is sent at once: a client that probes reads
//! from the three which layer answered and what it tripped. With the
//! block a refusal has one status, one body and the headers that the
//! operator chose, and it is held for a while, so that it is no faster
//! than an answer of the application.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use arkgate_engine::ir::{Answers, CompiledPolicy};
use pingora::proxy::Session;

use crate::AuditRecord;

/// The refusals that are held at one time, at the most. One more is sent
/// at once: a proxy that holds every refusal of a flood holds the flood.
pub const MAX_HELD: usize = 1024;

static HELD: AtomicUsize = AtomicUsize::new(0);

/// A place among the held refusals, given back when it is dropped, also
/// when the client goes away while it waits.
struct Place;

impl Place {
    fn take() -> Option<Self> {
        let mut held = HELD.load(Ordering::Relaxed);
        while held < MAX_HELD {
            match HELD.compare_exchange_weak(held, held + 1, Ordering::Relaxed, Ordering::Relaxed) {
                Ok(_) => return Some(Self),
                Err(now) => held = now,
            }
        }
        None
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        HELD.fetch_sub(1, Ordering::Relaxed);
    }
}

/// A refusal as its cause made it.
#[derive(Debug, Default)]
pub struct Refusal {
    pub status: u16,
    /// Empty for everything but an answer that a rule wrote itself.
    pub body: String,
    pub content_type: Option<String>,
    /// The seconds that a rate limit tells the client to wait.
    pub retry_after: Option<u64>,
    /// A rule or a decoy wrote this answer: it is what its author made
    /// it, and the block does not change it.
    pub written: bool,
    /// Headers that the answer has beside these, set last: those of a
    /// stage that asks for work.
    pub headers: Vec<(&'static str, String)>,
}

impl Refusal {
    pub fn status(status: u16) -> Self {
        Self {
            status,
            ..Self::default()
        }
    }
}

/// The status that a client gets for a refusal with this status.
pub fn status(face: Option<&Answers>, status: u16) -> u16 {
    match face {
        Some(Answers {
            status: Some(one),
            keep,
            ..
        }) if !keep.contains(&status) => *one,
        _ => status,
    }
}

/// How long a refusal is held: the least, and up to the jitter more.
fn wait(face: &Answers) -> Duration {
    let mut more = 0;
    if face.jitter_ms > 0 {
        let mut bytes = [0; 4];
        // Without random bytes the least is all there is.
        if openssl::rand::rand_bytes(&mut bytes).is_ok() {
            more = u32::from_be_bytes(bytes) % (face.jitter_ms + 1);
        }
    }
    Duration::from_millis(u64::from(face.delay_ms) + u64::from(more))
}

/// Answers a refusal: with the face of the policy when it has one, and
/// with the lures that go into a header. The audit record gets
/// the status that was sent and how long the answer was held.
pub async fn refuse(
    s: &mut Session,
    policy: &CompiledPolicy,
    a: &mut AuditRecord,
    refusal: Refusal,
) -> pingora::Result<()> {
    let face = policy.answers.as_ref().filter(|_| !refusal.written);
    let shown = status(face, refusal.status);
    a.status = shown;
    if let Some(face) = face
        && (face.delay_ms > 0 || face.jitter_ms > 0)
    {
        match Place::take() {
            Some(_place) => {
                let wait = wait(face);
                tokio::time::sleep(wait).await;
                a.held_ms = Some(wait.as_millis() as u16);
            }
            None => a.held_ms = Some(0),
        }
    }
    let (body, kind) = match face.and_then(|face| face.body.as_deref()) {
        Some(body) if refusal.body.is_empty() => {
            (body.to_owned(), face.and_then(|f| f.content_type.clone()))
        }
        _ => (refusal.body, refusal.content_type),
    };
    // A status that was changed says nothing of a limit, so the time to
    // wait goes with it.
    let retry_after = refusal.retry_after.filter(|_| shown == refusal.status);
    let (client, now) = (a.client, crate::snapshot::now());
    crate::trace::error_with(s, shown, body.into(), |header| {
        if let Some(kind) = kind {
            let _ = header.insert_header("content-type", kind);
        }
        if let Some(seconds) = retry_after {
            let _ = header.insert_header("retry-after", seconds.to_string());
        }
        for (name, value) in face.map(|face| face.headers.as_slice()).unwrap_or_default() {
            let _ = header.insert_header(name.clone(), value.as_str());
        }
        crate::lure::stamp(&policy.lures, header, client, now);
        for (name, value) in &refusal.headers {
            let _ = header.insert_header(*name, value.as_str());
        }
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_status_is_changed_unless_it_is_kept() {
        let face = Answers {
            status: Some(404),
            keep: vec![401, 429],
            ..Answers::default()
        };
        assert_eq!(status(None, 403), 403);
        assert_eq!(status(Some(&face), 403), 404);
        assert_eq!(status(Some(&face), 405), 404);
        assert_eq!(status(Some(&face), 429), 429);
        assert_eq!(status(Some(&face), 401), 401);
        let plain = Answers {
            body: Some("no".into()),
            ..Answers::default()
        };
        assert_eq!(status(Some(&plain), 403), 403);
    }

    #[test]
    fn a_wait_is_within_its_bounds() {
        let face = Answers {
            delay_ms: 40,
            jitter_ms: 60,
            ..Answers::default()
        };
        let mut seen = std::collections::BTreeSet::new();
        for _ in 0..400 {
            let wait = wait(&face).as_millis();
            assert!((40..=100).contains(&wait), "{wait}");
            seen.insert(wait);
        }
        assert!(seen.len() > 20, "{}", seen.len());
        let fixed = Answers {
            delay_ms: 25,
            ..Answers::default()
        };
        assert_eq!(wait(&fixed), Duration::from_millis(25));
    }

    #[test]
    fn no_more_than_the_most_are_held() {
        // Other tests of this process hold none: no test waits.
        let places: Vec<_> = std::iter::from_fn(Place::take).take(MAX_HELD + 8).collect();
        assert_eq!(places.len(), MAX_HELD);
        assert!(Place::take().is_none());
        drop(places);
        assert!(Place::take().is_some());
    }
}
