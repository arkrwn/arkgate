//! Requests that a stage of combined scoring holds before they go on,
//!
//! A stage with the action `slow` refuses nothing. Each request of its
//! client waits and is then forwarded, evaluated and scored as any other.
//! A client that probes pays with time for every answer, and the answers
//! that it gets are the real ones, so nothing tells it that it was seen.
//!
//! A request that waits holds a connection of the proxy too, so the wait
//! has two bounds:
//!
//! - [`MAX_WAITING`] requests wait at one time in the whole process,
//! - [`MAX_OF_A_CLIENT`] of them are of one client: an address, an IPv6
//!   address as its `/64`, or a subject when the stage is the one of a
//!   subject, from whatever addresses it comes.
//!
//! One more is not let through fast: it is refused at once, which costs
//! the proxy nothing. A client in such a stage therefore gets at most
//! [`MAX_OF_A_CLIENT`] answers in the time of one wait, however many
//! connections it opens.
//!
//! Nothing here allocates after the first request that waits: the map of
//! the clients has room for every place from the start.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{LazyLock, Mutex};
use std::time::Duration;

/// The requests that wait at one time, at the most.
pub const MAX_WAITING: usize = 1024;
/// The requests of one client among them, at the most.
pub const MAX_OF_A_CLIENT: u16 = 4;

/// Why a request got no place to wait in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Full {
    /// Its client has [`MAX_OF_A_CLIENT`] requests that wait.
    Client,
    /// The process has [`MAX_WAITING`] requests that wait.
    All,
}

impl Full {
    /// The name in the metric.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Client => "client-full",
            Self::All => "full",
        }
    }
}

/// Whose place a request waits in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Who {
    /// A client address.
    Address(IpAddr),
    /// The keyed hash of a subject, for the stage of a subject: a subject
    /// has its places wherever its requests come from, so one account with
    /// many addresses cannot take the places of the process.
    Subject(u64),
}

impl From<IpAddr> for Who {
    fn from(address: IpAddr) -> Self {
        Self::Address(address)
    }
}

/// A client in the map: whether it is a subject, and its address or hash.
type Client = (bool, u128);

impl Who {
    fn client(self) -> Client {
        match self {
            Self::Address(address) => (false, client_of(address)),
            Self::Subject(hash) => (true, u128::from(hash)),
        }
    }
}

/// The requests that wait, by their client. Never more entries than
/// requests, so never more than [`MAX_WAITING`].
struct Waiting(HashMap<Client, u16>, usize);

static WAITING: LazyLock<Mutex<Waiting>> =
    LazyLock::new(|| Mutex::new(Waiting(HashMap::with_capacity(MAX_WAITING), 0)));

/// The client that a place is counted for: an IPv4 address, or the `/64`
/// of an IPv6 address, as combined scoring keys a client.
fn client_of(address: IpAddr) -> u128 {
    match address {
        IpAddr::V4(v4) => u128::from(v4.to_ipv6_mapped()),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => u128::from(v4.to_ipv6_mapped()),
            None => u128::from(v6) & !u128::from(u64::MAX),
        },
    }
}

/// A place among the requests that wait. It is given back when it is
/// dropped, also when the request ends while it waits.
#[derive(Debug)]
pub struct Place(Client);

impl Place {
    /// A place for one more request of `client`, or why there is none. A
    /// lock that is poisoned gives none: the request is then refused, which
    /// is the answer that needs nothing of this module.
    pub fn take(who: impl Into<Who>) -> Result<Self, Full> {
        let key = who.into().client();
        let mut waiting = WAITING.lock().map_err(|_| Full::All)?;
        let Waiting(clients, all) = &mut *waiting;
        if *all >= MAX_WAITING {
            return Err(Full::All);
        }
        let mine = clients.entry(key).or_insert(0);
        if *mine >= MAX_OF_A_CLIENT {
            return Err(Full::Client);
        }
        *mine += 1;
        *all += 1;
        Ok(Self(key))
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let Ok(mut waiting) = WAITING.lock() else {
            return;
        };
        let Waiting(clients, all) = &mut *waiting;
        *all = all.saturating_sub(1);
        if let Some(mine) = clients.get_mut(&self.0) {
            *mine = mine.saturating_sub(1);
            if *mine == 0 {
                clients.remove(&self.0);
            }
        }
    }
}

/// The requests that wait now, for the gauge.
pub fn waiting() -> usize {
    WAITING.lock().map_or(0, |waiting| waiting.1)
}

/// How long one request waits: the least, and up to the jitter more, drawn
/// anew for each request so that the wait is no clock that a client can
/// read.
pub fn wait(delay_ms: u32, jitter_ms: u32) -> Duration {
    let mut more = 0;
    if jitter_ms > 0 {
        let mut bytes = [0; 4];
        // Without random bytes the least is all there is.
        if openssl::rand::rand_bytes(&mut bytes).is_ok() {
            more = u32::from_be_bytes(bytes) % (jitter_ms + 1);
        }
    }
    Duration::from_millis(u64::from(delay_ms) + u64::from(more))
}

/// Held by every test that takes a place: the places are of the process,
/// and a test that counts them must not see those of another test.
#[cfg(test)]
pub(crate) static ALONE: Mutex<()> = Mutex::new(());

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    // One test for everything that takes a place: the places are of the
    // process, and two tests that filled them would see each other.
    #[test]
    fn a_client_and_the_process_have_their_most_and_a_place_comes_back() {
        let _alone = ALONE.lock().unwrap_or_else(|poison| poison.into_inner());
        let client = ip("198.51.100.7");
        let mine: Vec<_> = std::iter::from_fn(|| Place::take(client).ok())
            .take(usize::from(MAX_OF_A_CLIENT) + 3)
            .collect();
        assert_eq!(mine.len(), usize::from(MAX_OF_A_CLIENT));
        assert_eq!(Place::take(client).unwrap_err(), Full::Client);
        // Another client has places of its own.
        let other = Place::take(ip("198.51.100.8")).unwrap();
        // An IPv6 client is its /64, and an IPv4 address in the form of
        // IPv6 is that address.
        let six: Vec<_> = (0..MAX_OF_A_CLIENT)
            .map(|at| Place::take(ip(&format!("2001:db8:0:1::{at}"))).unwrap())
            .collect();
        assert_eq!(
            Place::take(ip("2001:db8:0:1:ffff::9")).unwrap_err(),
            Full::Client
        );
        assert!(Place::take(ip("2001:db8:0:2::1")).is_ok());
        assert_eq!(
            Place::take(ip("::ffff:198.51.100.7")).unwrap_err(),
            Full::Client
        );
        // A subject has places of its own, however its hash reads as an
        // address, and no more of them from another address.
        let hash = u64::from_be_bytes([0, 0, 0, 0, 198, 51, 100, 7]);
        let subject: Vec<_> = (0..MAX_OF_A_CLIENT)
            .map(|_| Place::take(Who::Subject(hash)).unwrap())
            .collect();
        assert_eq!(Place::take(Who::Subject(hash)).unwrap_err(), Full::Client);
        assert!(Place::take(Who::Subject(hash + 1)).is_ok());
        drop(subject);
        // A place that is given back is there again.
        drop(mine);
        assert!(Place::take(client).is_ok());
        drop((other, six));
        assert_eq!(waiting(), 0);
        // The process: one place for each of many clients, and no more.
        let address = |at: usize| ip(&format!("203.0.{}.{}", at / 250, at % 250 + 1));
        let all: Vec<_> = (0..MAX_WAITING + 8)
            .map_while(|at| Place::take(address(at)).ok())
            .collect();
        assert_eq!(all.len(), MAX_WAITING);
        assert_eq!(waiting(), MAX_WAITING);
        assert_eq!(Place::take(ip("192.0.2.1")).unwrap_err(), Full::All);
        drop(all);
        assert_eq!(waiting(), 0);
        assert!(Place::take(ip("192.0.2.1")).is_ok());
    }

    #[test]
    fn a_wait_is_within_its_bounds() {
        let mut seen = std::collections::BTreeSet::new();
        for _ in 0..400 {
            let wait = wait(200, 300).as_millis();
            assert!((200..=500).contains(&wait), "{wait}");
            seen.insert(wait);
        }
        assert!(seen.len() > 20, "{}", seen.len());
        assert_eq!(wait(2_000, 0), Duration::from_millis(2_000));
        assert_eq!(
            client_of(ip("198.51.100.7")),
            client_of(ip("::ffff:198.51.100.7"))
        );
        assert_ne!(
            client_of(ip("2001:db8:0:1::1")),
            client_of(ip("2001:db8:0:2::1"))
        );
    }
}
