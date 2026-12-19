//! The store of the response cache. See ADR 0045.
//!
//! It keeps answers under a key and under a bound on memory, and it knows
//! nothing of HTTP beyond the headers that it gives back. Which request may
//! look and which answer may be stored is decided by its callers.

use std::{
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use bytes::Bytes;
use http::{HeaderName, HeaderValue};
use lru::LruCache;

/// What every entry costs besides its bytes, counted against the bound.
const OVERHEAD: usize = 256;

/// A key that two requests share only when every part of them is the same.
///
/// Each part is written with its length in front. Without that, parts
/// could be moved across their border: the route `a` with the host `bc`
/// and the route `ab` with the host `c` must not be one key.
#[derive(Default)]
pub struct Key(Vec<u8>);

impl Key {
    pub fn part(mut self, bytes: &[u8]) -> Self {
        self.0
            .extend_from_slice(&(bytes.len() as u64).to_be_bytes());
        self.0.extend_from_slice(bytes);
        self
    }

    /// A part that may be absent. An absent header and an empty one are two
    /// things to an upstream, so they are two keys.
    pub fn maybe(mut self, bytes: Option<&[u8]>) -> Self {
        match bytes {
            Some(bytes) => {
                self.0.push(1);
                self.part(bytes)
            }
            None => {
                self.0.push(0);
                self
            }
        }
    }
}

/// An answer as it is given again.
pub struct Stored {
    pub headers: Vec<(HeaderName, HeaderValue)>,
    pub body: Bytes,
    /// When the upstream gave it, for the `Age` header.
    pub since: Instant,
}

struct Entry {
    stored: Arc<Stored>,
    until: Instant,
    size: usize,
}

struct Inner {
    entries: LruCache<Box<[u8]>, Entry>,
    bytes: usize,
}

pub struct Store {
    inner: Mutex<Inner>,
    budget: usize,
}

impl Store {
    /// A store that holds at most `budget` bytes in all its entries.
    pub fn new(budget: usize) -> Self {
        Self {
            inner: Mutex::new(Inner {
                entries: LruCache::unbounded(),
                bytes: 0,
            }),
            budget,
        }
    }

    /// The answer under a key, when there is one and its time is not over.
    /// An entry past its time is never given, and it is removed here.
    pub fn get(&self, key: &Key, now: Instant) -> Option<Arc<Stored>> {
        // A store that cannot be read has no answer, which is a miss.
        let mut inner = self.inner.lock().ok()?;
        let entry = inner.entries.get(key.0.as_slice())?;
        if now < entry.until {
            return Some(entry.stored.clone());
        }
        if let Some(gone) = inner.entries.pop(key.0.as_slice()) {
            inner.bytes -= gone.size;
        }
        None
    }

    /// Keeps an answer for `life`. Entries that were used longest ago make
    /// room. An answer that is larger than the whole store is not kept.
    /// Returns whether it was kept.
    pub fn put(&self, key: Key, stored: Stored, life: Duration, now: Instant) -> bool {
        let headers: usize = stored
            .headers
            .iter()
            .map(|(name, value)| name.as_str().len() + value.len())
            .sum();
        let size = OVERHEAD + key.0.len() + headers + stored.body.len();
        if life.is_zero() || size > self.budget {
            return false;
        }
        let Ok(mut inner) = self.inner.lock() else {
            return false;
        };
        let entry = Entry {
            stored: Arc::new(stored),
            until: now + life,
            size,
        };
        if let Some(old) = inner.entries.put(key.0.into_boxed_slice(), entry) {
            inner.bytes -= old.size;
        }
        inner.bytes += size;
        while inner.bytes > self.budget {
            let Some((_, gone)) = inner.entries.pop_lru() else {
                break;
            };
            inner.bytes -= gone.size;
        }
        true
    }

    /// Entries and bytes held, for the metrics.
    pub fn held(&self) -> (usize, usize) {
        self.inner
            .lock()
            .map_or((0, 0), |inner| (inner.entries.len(), inner.bytes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn answer(body: &'static str) -> Stored {
        Stored {
            headers: vec![(
                HeaderName::from_static("content-type"),
                HeaderValue::from_static("application/json"),
            )],
            body: Bytes::from_static(body.as_bytes()),
            since: Instant::now(),
        }
    }

    fn key(parts: &[&str]) -> Key {
        parts
            .iter()
            .fold(Key::default(), |key, part| key.part(part.as_bytes()))
    }

    const MINUTE: Duration = Duration::from_secs(60);

    #[test]
    fn parts_of_a_key_cannot_move_across_their_border() {
        let same = |a: &Key, b: &Key| a.0 == b.0;
        assert!(same(&key(&["a", "bc"]), &key(&["a", "bc"])));
        for (a, b) in [
            (key(&["a", "bc"]), key(&["ab", "c"])),
            (key(&["a", "b"]), key(&["a", "b", ""])),
            (key(&["ab"]), key(&["a", "b"])),
            (key(&["a\0\0\0\0\0\0\0\u{1}b"]), key(&["a", "b"])),
        ] {
            assert!(!same(&a, &b));
        }
        let (absent, empty) = (Key::default().maybe(None), Key::default().maybe(Some(b"")));
        assert!(!same(&absent, &empty));
        // An absent part and then `x` is not a present `x`.
        let (a, b) = (
            Key::default().maybe(None).part(b"x"),
            Key::default().maybe(Some(b"x")),
        );
        assert!(!same(&a, &b));
    }

    #[test]
    fn an_answer_is_given_until_its_time_is_over_and_never_after() {
        let store = Store::new(1 << 20);
        let now = Instant::now();
        assert!(store.get(&key(&["a"]), now).is_none());
        assert!(store.put(key(&["a"]), answer("one"), MINUTE, now));
        assert_eq!(store.get(&key(&["a"]), now).unwrap().body, "one");
        assert!(store.get(&key(&["b"]), now).is_none());
        let last = now + MINUTE - Duration::from_millis(1);
        assert!(store.get(&key(&["a"]), last).is_some());
        assert!(store.get(&key(&["a"]), now + MINUTE).is_none());
        // It is gone, not only hidden.
        assert_eq!(store.held(), (0, 0));
        assert!(store.get(&key(&["a"]), now).is_none());
        // A life of no time at all is not a life.
        assert!(!store.put(key(&["a"]), answer("one"), Duration::ZERO, now));
    }

    #[test]
    fn a_new_answer_takes_the_place_of_the_old_one() {
        let store = Store::new(1 << 20);
        let now = Instant::now();
        store.put(key(&["a"]), answer("one"), MINUTE, now);
        let (_, before) = store.held();
        store.put(key(&["a"]), answer("three"), MINUTE, now);
        assert_eq!(store.get(&key(&["a"]), now).unwrap().body, "three");
        assert_eq!(store.held(), (1, before + 2));
    }

    #[test]
    fn a_full_store_drops_what_was_used_longest_ago() {
        let one = OVERHEAD + 8 + 1 + "content-type".len() + "application/json".len() + 3;
        let store = Store::new(3 * one);
        let now = Instant::now();
        for name in ["a", "b", "c"] {
            assert!(store.put(key(&[name]), answer("one"), MINUTE, now));
        }
        assert_eq!(store.held(), (3, 3 * one));
        // `a` is used, so `b` is the one that waited longest.
        assert!(store.get(&key(&["a"]), now).is_some());
        assert!(store.put(key(&["d"]), answer("one"), MINUTE, now));
        assert_eq!(store.held(), (3, 3 * one));
        assert!(store.get(&key(&["b"]), now).is_none());
        for name in ["a", "c", "d"] {
            assert!(store.get(&key(&[name]), now).is_some(), "{name}");
        }
        // One that does not fit at all leaves the store as it is.
        let large = Stored {
            body: Bytes::from(vec![0; 3 * one]),
            ..answer("")
        };
        assert!(!store.put(key(&["e"]), large, MINUTE, now));
        assert_eq!(store.held(), (3, 3 * one));
    }

    /// The bound holds whatever is put in, in whatever order.
    #[test]
    fn the_bound_on_memory_holds() {
        let budget = 64 * 1024;
        let store = Store::new(budget);
        let now = Instant::now();
        for n in 0..2000u32 {
            let stored = Stored {
                body: Bytes::from(vec![0; (n as usize * 37) % 9000]),
                ..answer("")
            };
            store.put(key(&[&(n % 300).to_string()]), stored, MINUTE, now);
            let (entries, bytes) = store.held();
            assert!(bytes <= budget, "{bytes}");
            assert!(entries > 0);
        }
    }
}
