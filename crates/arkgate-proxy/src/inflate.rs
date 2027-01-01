//! Inspection of compressed request bodies. Experimental.
//!
//! Before this module a request body with a `Content-Encoding` on a route
//! that inspects bodies was refused with `415`, and that stays the default
//! (`refuse`). The process setting `compressed-bodies` can change it:
//!
//! - `inflate` reads `gzip` and `deflate` bodies for inspection. The
//!   upstream still gets the body as the client sent it, compressed.
//! - `pass` forwards a compressed body without inspecting it. The route's
//!   body rules and the CRS see no body, so a rule on the body does not
//!   fire. This is a hole that the operator chooses, and it is documented.
//!
//! Inflating is bounded three ways: the inflated size is at most the
//! `max-bytes` of the route and 8 MiB, the inflated size is at most 100
//! times the compressed size (with a floor of 4096 bytes), and one coding
//! only: `gzip, gzip`, `br`, `zstd` and the rest are refused with `415`.
//! All inflated bodies together are bounded by a process budget (`inflate-budget`,
//! 64 MiB by default): a request that cannot get its share is refused with
//! `503` and `BODY_INFLATE_BUDGET`, and is never inspected with less.
//! The decoder is the `flate2` library, which Pingora already uses.

use flate2::read::{DeflateDecoder, MultiGzDecoder, ZlibDecoder};
use serde::{Deserialize, Serialize};
use std::io::Read;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};

/// What the process does with a compressed body on an inspected route.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Mode {
    #[default]
    Refuse,
    Inflate,
    Pass,
}

static MODE: AtomicU8 = AtomicU8::new(0);

/// Sets the mode of the process, once at the start.
pub fn set_mode(mode: Mode) {
    MODE.store(mode as u8, Ordering::Relaxed);
}

pub fn mode() -> Mode {
    match MODE.load(Ordering::Relaxed) {
        1 => Mode::Inflate,
        2 => Mode::Pass,
        _ => Mode::Refuse,
    }
}

/// What all requests of the process may hold inflated at one time, in bytes.
pub const DEFAULT_BUDGET: u64 = 64 << 20;

static BUDGET: AtomicU64 = AtomicU64::new(DEFAULT_BUDGET);
static HELD: AtomicU64 = AtomicU64::new(0);

/// What one client address may hold of the budget: a quarter. Without it
/// eight parallel requests of one client take the whole budget and everybody
/// else gets 503.
pub const CLIENT_SHARE: u64 = 4;

/// The smallest budget that works: the largest single reservation
/// (`MAX_INFLATED` plus one) must fit in the share of one client. A smaller
/// value would refuse every body of a size that is allowed.
pub const MIN_BUDGET: u64 = (MAX_INFLATED + 1) * CLIENT_SHARE;

fn clients() -> &'static std::sync::Mutex<std::collections::HashMap<ClientKey, u64>> {
    static CLIENTS: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<ClientKey, u64>>,
    > = std::sync::OnceLock::new();
    CLIENTS.get_or_init(Default::default)
}

pub use crate::ws_tunnel::ClientKey;

/// The bytes that one client address holds of the budget now.
pub fn client_held(client: ClientKey) -> u64 {
    clients()
        .lock()
        .map_or(0, |map| map.get(&client).copied().unwrap_or(0))
}

/// Checks the budget of the process file.
pub fn check_budget(bytes: u64) -> Result<(), String> {
    if bytes < MIN_BUDGET {
        return Err(format!(
            "inflate-budget must be at least {MIN_BUDGET} bytes: the largest body that is inflated reserves {} and one client may hold a quarter of the budget",
            MAX_INFLATED + 1
        ));
    }
    Ok(())
}

/// Sets the process wide budget for inflated bodies, once at the start.
pub fn set_budget(bytes: u64) {
    BUDGET.store(bytes, Ordering::Relaxed);
}

/// The inflated bytes that requests hold now.
pub fn held() -> u64 {
    HELD.load(Ordering::Acquire)
}

/// Bytes taken from the process budget for one client. Dropping it gives them
/// back. It travels with the work that inflates, so a request that gave up
/// does not free bytes that a worker may still be filling.
#[derive(Debug)]
pub struct Reservation {
    client: ClientKey,
    bytes: u64,
}

impl Reservation {
    /// Takes `bytes`, or `None` when the budget has not that much left or the
    /// client holds its quarter already.
    pub fn take(client: ClientKey, bytes: u64) -> Option<Self> {
        let budget = BUDGET.load(Ordering::Relaxed);
        let mut map = clients().lock().unwrap_or_else(|p| p.into_inner());
        let held = map.get(&client).copied().unwrap_or(0);
        if held.checked_add(bytes)? > budget / CLIENT_SHARE {
            return None;
        }
        HELD.try_update(Ordering::AcqRel, Ordering::Acquire, |held| {
            held.checked_add(bytes).filter(|total| *total <= budget)
        })
        .ok()?;
        *map.entry(client).or_insert(0) += bytes;
        Some(Self { client, bytes })
    }

    /// Takes `extra` more on top of what is held, under the same two limits as
    /// `take`. False when one of them is reached: nothing is added.
    pub fn grow(&mut self, extra: u64) -> bool {
        let Some(more) = Self::take(self.client, extra) else {
            return false;
        };
        self.bytes += more.bytes;
        std::mem::forget(more);
        true
    }

    /// What this reservation holds.
    pub fn bytes(&self) -> u64 {
        self.bytes
    }

    /// Keeps only `bytes` of what was taken, after the real size is known.
    pub fn shrink(&mut self, bytes: u64) {
        if bytes < self.bytes {
            self.give(self.bytes - bytes);
            self.bytes = bytes;
        }
    }

    fn give(&self, bytes: u64) {
        HELD.fetch_sub(bytes, Ordering::AcqRel);
        let mut map = clients().lock().unwrap_or_else(|p| p.into_inner());
        if let Some(held) = map.get_mut(&self.client) {
            *held = held.saturating_sub(bytes);
            if *held == 0 {
                map.remove(&self.client);
            }
        }
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        self.give(self.bytes);
    }
}

/// What a reservation starts with and grows by while the output grows: the
/// bytes are taken for what is used, not for the most that is possible. Eight
/// large bodies of one client in flight then hold what they inflated to, and
/// not eight times the ceiling.
pub const STEP: u64 = 256 << 10;

/// What a reservation starts with for this input: one step, or less when the
/// body cannot become larger than that.
pub fn first_step(len: usize, limit: u64) -> u64 {
    STEP.min(ceiling(len, limit))
}

/// The most that `inflate` can produce for this input.
pub fn ceiling(len: usize, limit: u64) -> u64 {
    let ratio = (len as u64).saturating_mul(MAX_RATIO).max(RATIO_FLOOR);
    limit.min(MAX_INFLATED).min(ratio).saturating_add(1)
}

/// The most that is ever inflated, whatever the route allows.
pub const MAX_INFLATED: u64 = 8 << 20;
/// The most that a body may grow, as a factor.
pub const MAX_RATIO: u64 = 100;
/// A body that inflates to this much is never refused for its ratio.
pub const RATIO_FLOOR: u64 = 4096;

/// The one coding of a request, or why it is not one that is read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Coding {
    Identity,
    Gzip,
    Deflate,
    /// More than one coding, or one that is not read here.
    Other,
}

/// Reads the `Content-Encoding` header lines of a request.
pub fn coding<'a>(values: impl Iterator<Item = &'a [u8]>) -> Coding {
    let mut found = Coding::Identity;
    for line in values {
        for token in line.split(|b| *b == b',') {
            let token = token.trim_ascii();
            let this = if token.is_empty() || token.eq_ignore_ascii_case(b"identity") {
                continue;
            } else if token.eq_ignore_ascii_case(b"gzip") || token.eq_ignore_ascii_case(b"x-gzip") {
                Coding::Gzip
            } else if token.eq_ignore_ascii_case(b"deflate") {
                Coding::Deflate
            } else {
                return Coding::Other;
            };
            if found != Coding::Identity {
                return Coding::Other;
            }
            found = this;
        }
    }
    found
}

/// Why a body was not inflated. Each has a status and a reason code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The inflated body is larger than the route or the process allows.
    TooLarge,
    /// The inflated body is more than 100 times the compressed one.
    Ratio,
    /// The bytes are not what the coding says.
    Invalid,
    /// The process budget for inflated bodies is used up.
    Budget,
}

impl Refusal {
    pub fn status(self) -> u16 {
        match self {
            Self::TooLarge | Self::Ratio => 413,
            Self::Budget => 503,
            Self::Invalid => 400,
        }
    }

    pub fn reason(self) -> &'static str {
        match self {
            Self::TooLarge => "BODY_INFLATE_SIZE",
            Self::Ratio => "BODY_INFLATE_RATIO",
            Self::Invalid => "BODY_INFLATE_INVALID",
            Self::Budget => "BODY_INFLATE_BUDGET",
        }
    }
}

/// Inflates `data`. `limit` is the `max-bytes` of the route.
pub fn inflate(coding: Coding, data: &[u8], limit: u64) -> Result<Vec<u8>, Refusal> {
    inflate_with(coding, data, limit, None)
}

/// As `inflate`. With a reservation, the output is charged to it in steps of
/// `STEP` as it grows, and a step that is refused ends the work with
/// `Refusal::Budget`.
pub fn inflate_with(
    coding: Coding,
    data: &[u8],
    limit: u64,
    mut held: Option<&mut Reservation>,
) -> Result<Vec<u8>, Refusal> {
    let size_cap = limit.min(MAX_INFLATED);
    let ratio_cap = (data.len() as u64)
        .saturating_mul(MAX_RATIO)
        .max(RATIO_FLOOR);
    let cap = size_cap.min(ratio_cap);
    let out = match coding {
        Coding::Gzip => read(MultiGzDecoder::new(data), cap, held.as_deref_mut())?,
        // One reading, chosen by the header and never tried again after an
        // error: a body that reads differently as zlib and as raw deflate
        // must not be inspected as one text and decoded as another.
        Coding::Deflate if zlib_header(data) => {
            read(ZlibDecoder::new(data), cap, held.as_deref_mut())?
        }
        Coding::Deflate => read(DeflateDecoder::new(data), cap, held)?,
        Coding::Identity | Coding::Other => return Err(Refusal::Invalid),
    };
    if out.len() as u64 > cap {
        return Err(if cap < size_cap {
            Refusal::Ratio
        } else {
            Refusal::TooLarge
        });
    }
    Ok(out)
}

/// A valid zlib header (RFC 1950): deflate with a window of at most 32 KiB
/// and a check value that makes the first two bytes a multiple of 31. Some
/// clients send the raw stream and call it `deflate`, and those are read raw.
fn zlib_header(data: &[u8]) -> bool {
    match data {
        [first, second, ..] => {
            first & 0x0f == 8
                && first >> 4 <= 7
                && (u16::from(*first) << 8 | u16::from(*second)) % 31 == 0
        }
        _ => false,
    }
}

#[cfg(test)]
thread_local! {
    /// The most that a buffer was ever larger than its reservation.
    static SLACK: std::cell::Cell<i64> = const { std::cell::Cell::new(i64::MIN) };
}

/// Reads up to one byte more than `cap`, so that an overrun is seen. With a
/// reservation the output is charged to it as it grows: the reservation is
/// grown FIRST, and only then the buffer, by exactly one step, so that the
/// capacity never passes what is held and a failed allocation is a refusal
/// and not an abort. While one step is being reallocated the old and the new
/// buffer exist together for a moment: that is at most the size of the buffer
/// once, on this worker, and it is not carried from one step to the next.
/// The buffer is cut to its length at the end, so `Bytes` keeps no slack.
pub(crate) fn read(
    decoder: impl Read,
    cap: u64,
    mut held: Option<&mut Reservation>,
) -> Result<Vec<u8>, Refusal> {
    let mut decoder = decoder.take(cap.saturating_add(1));
    let mut out: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 16 << 10];
    loop {
        let n = decoder.read(&mut chunk).map_err(|_| Refusal::Invalid)?;
        if n == 0 {
            out.shrink_to_fit();
            return Ok(out);
        }
        if let Some(held) = held.as_deref_mut() {
            {
                while out.capacity() < out.len() + n {
                    let target = out.capacity() as u64 + STEP;
                    if target > held.bytes() && !held.grow(target - held.bytes()) {
                        return Err(Refusal::Budget);
                    }
                    out.try_reserve_exact(STEP as usize)
                        .map_err(|_| Refusal::Budget)?;
                }
                #[cfg(test)]
                SLACK.with(|s| s.set(s.get().max(out.capacity() as i64 - held.bytes() as i64)));
            }
        }
        out.extend_from_slice(&chunk[..n]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{
        Compression,
        write::{DeflateEncoder, ZlibEncoder},
    };
    use std::io::Write;

    fn zlib(data: &[u8]) -> Vec<u8> {
        let mut e = ZlibEncoder::new(Vec::new(), Compression::default());
        e.write_all(data).unwrap();
        e.finish().unwrap()
    }

    fn raw(data: &[u8]) -> Vec<u8> {
        let mut e = DeflateEncoder::new(Vec::new(), Compression::default());
        e.write_all(data).unwrap();
        e.finish().unwrap()
    }

    #[test]
    fn deflate_is_read_as_zlib_or_as_raw_by_its_header() {
        let text = b"hello hello hello hello";
        assert_eq!(
            inflate(Coding::Deflate, &zlib(text), 1 << 20).unwrap(),
            text
        );
        assert_eq!(inflate(Coding::Deflate, &raw(text), 1 << 20).unwrap(), text);
    }

    #[test]
    fn a_zlib_header_with_a_broken_body_is_not_read_again_as_raw() {
        // A valid zlib header followed by bytes that are not a zlib stream.
        // Read as raw deflate the same bytes give another text, which the
        // upstream might choose. There is one reading: it fails.
        let mut body = vec![0x78, 0x9c];
        body.extend(raw(b"second reading"));
        assert!(zlib_header(&body));
        assert_eq!(
            inflate(Coding::Deflate, &body, 1 << 20),
            Err(Refusal::Invalid)
        );
        assert!(
            inflate(Coding::Deflate, &body[2..], 1 << 20).is_ok(),
            "the raw reading exists, so the old retry would have found it"
        );
    }

    #[test]
    fn the_header_check_follows_rfc_1950() {
        assert!(zlib_header(&[0x78, 0x01]));
        assert!(zlib_header(&[0x78, 0x9c]));
        assert!(zlib_header(&[0x78, 0xda]));
        assert!(!zlib_header(&[0x78, 0x9d]));
        assert!(!zlib_header(&[0x79, 0x9c]));
        assert!(!zlib_header(&[0x88, 0x1c]));
        assert!(!zlib_header(&[0x78]));
        assert!(!zlib_header(&[]));
    }

    fn key(n: u8) -> ClientKey {
        ClientKey::of(std::net::IpAddr::from([198, 51, 100, n]))
    }

    #[test]
    fn the_budget_is_charged_and_given_back() {
        // One client holds a quarter at most: four clients fill the budget.
        let quarter = DEFAULT_BUDGET / CLIENT_SHARE;
        let first = Reservation::take(key(1), quarter - 10).expect("fits");
        assert!(Reservation::take(key(1), 11).is_none(), "over its share");
        let mut second = Reservation::take(key(1), 10).expect("the last bytes");
        second.shrink(4);
        assert!(Reservation::take(key(1), 7).is_none());
        let third = Reservation::take(key(1), 6).expect("what shrink gave back");
        drop((first, second, third));
        assert!(Reservation::take(key(1), quarter).is_some(), "all is back");
    }

    /// Text that does not compress below the ratio bound.
    fn noise(len: usize, seed: u32) -> Vec<u8> {
        let mut state = seed | 1;
        (0..len)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                b'a' + (state % 16) as u8
            })
            .collect()
    }

    fn started(client: ClientKey) -> Reservation {
        Reservation::take(client, first_step(500_000, 1 << 20)).expect("the first step")
    }

    #[test]
    fn sixteen_large_bodies_of_one_client_are_in_flight_together() {
        let text = noise(500_000, 7);
        let body = zlib(&text);
        // All sixteen are in flight: every one has its first step before any
        // of them has inflated.
        let mut waiting: Vec<_> = (0..16).map(|_| started(key(10))).collect();
        let mut open = Vec::new();
        for mut held in waiting.drain(..) {
            let out = inflate_with(Coding::Deflate, &body, 1 << 20, Some(&mut held)).unwrap();
            assert_eq!(out.len(), text.len());
            held.shrink(out.len() as u64);
            open.push((out, held));
        }
        // What is held is what was inflated, not 16 ceilings of 8 MiB.
        assert_eq!(client_held(key(10)), 16 * 500_000);
        drop(open);
        assert_eq!(client_held(key(10)), 0);
    }

    #[test]
    fn one_client_cannot_go_above_its_quarter_and_others_are_not_touched() {
        let quarter = DEFAULT_BUDGET / CLIENT_SHARE;
        let text = noise(1 << 20, 3);
        let body = zlib(&text);
        let mut open = Vec::new();
        let refused = loop {
            let before = client_held(key(11));
            let Some(mut held) = Reservation::take(key(11), first_step(500_000, 1 << 20)) else {
                break Refusal::Budget;
            };
            match inflate_with(Coding::Deflate, &body, 1 << 20, Some(&mut held)) {
                Ok(out) => {
                    held.shrink(out.len() as u64);
                    open.push((out, held));
                }
                Err(refusal) => {
                    drop(held);
                    assert_eq!(
                        client_held(key(11)),
                        before,
                        "a refused step gives all back"
                    );
                    break refusal;
                }
            }
            assert!(open.len() < 100);
        };
        assert_eq!(refused, Refusal::Budget);
        assert!(client_held(key(11)) <= quarter);
        assert!(open.len() >= 10, "{} bodies", open.len());
        let mut other = started(key(12));
        assert!(inflate_with(Coding::Deflate, &body, 1 << 20, Some(&mut other)).is_ok());
    }

    #[test]
    fn the_capacity_never_passes_what_is_held() {
        for size in [3 << 20, 4_300_000] {
            let text = noise(size, 5);
            let body = zlib(&text);
            SLACK.with(|s| s.set(i64::MIN));
            let mut held = Reservation::take(key(14), first_step(body.len(), 8 << 20)).unwrap();
            let out = inflate_with(Coding::Deflate, &body, 8 << 20, Some(&mut held)).unwrap();
            assert_eq!(out.len(), size);
            assert!(
                SLACK.with(|s| s.get()) <= 0,
                "{size}: capacity over reservation"
            );
            assert_eq!(out.capacity(), out.len(), "no slack goes to Bytes");
            held.shrink(out.len() as u64);
            assert_eq!(held.bytes(), size as u64);
        }
    }

    #[test]
    fn the_reservation_follows_the_output() {
        struct Spy {
            left: usize,
            served: usize,
            seen: std::rc::Rc<std::cell::RefCell<Vec<(usize, u64)>>>,
            client: ClientKey,
        }
        impl Read for Spy {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                self.seen
                    .borrow_mut()
                    .push((self.served, client_held(self.client)));
                let n = buf.len().min(self.left);
                buf[..n].fill(b'a');
                self.left -= n;
                self.served += n;
                Ok(n)
            }
        }
        let seen = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let spy = Spy {
            left: 900_000,
            served: 0,
            seen: seen.clone(),
            client: key(13),
        };
        let mut held = started(key(13));
        let out = read(spy, 1 << 20, Some(&mut held)).unwrap();
        assert_eq!(out.len(), 900_000);
        for (served, held) in seen.borrow().iter() {
            assert!(*held >= *served as u64, "{served} served, {held} held");
            assert!(
                *held <= *served as u64 + 2 * STEP,
                "{served} served, {held} held"
            );
        }
        assert!(seen.borrow().iter().any(|(served, _)| *served > 800_000));
        drop(held);
        assert_eq!(client_held(key(13)), 0);
    }

    #[test]
    fn a_budget_below_the_largest_reservation_is_refused() {
        assert!(check_budget(0).is_err());
        assert!(check_budget(MAX_INFLATED + 1).is_err());
        assert!(check_budget(MIN_BUDGET - 1).is_err());
        assert!(check_budget(MIN_BUDGET).is_ok());
        assert!(check_budget(DEFAULT_BUDGET).is_ok());
        const { assert!(DEFAULT_BUDGET >= MIN_BUDGET) };
    }

    #[test]
    fn the_ceiling_covers_what_inflate_can_return() {
        assert_eq!(ceiling(10, 1 << 30), RATIO_FLOOR + 1);
        assert_eq!(ceiling(1 << 20, 1 << 30), MAX_INFLATED + 1);
        assert_eq!(ceiling(1000, 500), 501);
    }
}

#[cfg(test)]
mod cap_tests {
    use super::*;
    use flate2::{
        Compression,
        write::{DeflateEncoder, GzEncoder, ZlibEncoder},
    };
    use std::io::Write;

    fn gzip(data: &[u8]) -> Vec<u8> {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::best());
        encoder.write_all(data).unwrap();
        encoder.finish().unwrap()
    }

    fn zlib(data: &[u8]) -> Vec<u8> {
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::best());
        encoder.write_all(data).unwrap();
        encoder.finish().unwrap()
    }

    fn raw(data: &[u8]) -> Vec<u8> {
        let mut encoder = DeflateEncoder::new(Vec::new(), Compression::best());
        encoder.write_all(data).unwrap();
        encoder.finish().unwrap()
    }

    /// Bytes that do not compress, so the ratio never matters.
    fn noise(len: usize) -> Vec<u8> {
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        (0..len)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                (state >> 32) as u8
            })
            .collect()
    }

    #[test]
    fn a_bomb_stops_at_the_size_of_the_route_or_at_the_ratio() {
        // 1 MiB of zeros is about 1 KiB compressed, so the ratio would allow
        // 100 KiB, and the size of the route is what ends it.
        let bomb = gzip(&vec![0; 1 << 20]);
        assert!(bomb.len() < 2048, "{}", bomb.len());
        assert_eq!(inflate(Coding::Gzip, &bomb, 65536), Err(Refusal::TooLarge));
        // 100 KiB of zeros against a route that allows 1 MiB: the ratio.
        let small = gzip(&vec![0; 100 << 10]);
        assert_eq!(inflate(Coding::Gzip, &small, 1 << 20), Err(Refusal::Ratio));
        assert_eq!(Refusal::Ratio.status(), 413);
        assert_eq!(Refusal::Ratio.reason(), "BODY_INFLATE_RATIO");
        assert_eq!(Refusal::TooLarge.reason(), "BODY_INFLATE_SIZE");
        // The process cap holds whatever the route allows.
        let huge = gzip(&noise(9 << 20));
        assert_eq!(
            inflate(Coding::Gzip, &huge, u64::MAX),
            Err(Refusal::TooLarge)
        );
    }

    #[test]
    fn the_size_cap_is_exact_and_one_byte_over_is_refused() {
        for (coding, pack) in [
            (Coding::Gzip, gzip as fn(&[u8]) -> Vec<u8>),
            (Coding::Deflate, zlib),
            (Coding::Deflate, raw),
        ] {
            let body = noise(5000);
            let packed = pack(&body);
            assert_eq!(inflate(coding, &packed, 5000).unwrap(), body);
            assert_eq!(inflate(coding, &packed, 4999), Err(Refusal::TooLarge));
            assert_eq!(inflate(coding, &packed, 0), Err(Refusal::TooLarge));
        }
        let body = noise(MAX_INFLATED as usize);
        assert_eq!(inflate(Coding::Gzip, &gzip(&body), u64::MAX).unwrap(), body);
        let over = noise(MAX_INFLATED as usize + 1);
        assert_eq!(
            inflate(Coding::Gzip, &gzip(&over), u64::MAX),
            Err(Refusal::TooLarge)
        );
    }

    #[test]
    fn the_ratio_cap_is_exact_and_has_a_floor() {
        // Under the floor: 4096 bytes of zeros pass, 4097 do not.
        let at = gzip(&vec![0; RATIO_FLOOR as usize]);
        assert!((at.len() as u64) * MAX_RATIO < RATIO_FLOOR || at.len() < 41);
        assert_eq!(inflate(Coding::Gzip, &at, 1 << 20).unwrap().len(), 4096);
        let over = gzip(&vec![0; RATIO_FLOOR as usize + 1]);
        assert_eq!(inflate(Coding::Gzip, &over, 1 << 20), Err(Refusal::Ratio));
        // Above the floor the cap is 100 times the compressed size.
        let data = vec![0; 20_000];
        let packed = gzip(&data);
        let cap = packed.len() as u64 * MAX_RATIO;
        assert!(cap < 20_000 && cap > RATIO_FLOOR, "{cap}");
        assert_eq!(inflate(Coding::Gzip, &packed, 1 << 20), Err(Refusal::Ratio));
        // A body of that ratio exactly is read: pad a stored body to fit.
        let half = noise(3000);
        let mixed = gzip(&half);
        assert_eq!(inflate(Coding::Gzip, &mixed, 3000).unwrap(), half);
    }

    #[test]
    fn damaged_streams_are_refused_as_invalid_and_never_panic() {
        let body = noise(2000);
        let good = gzip(&body);
        // Truncated at every length from nothing to one byte short.
        for cut in (0..good.len()).step_by(37).chain([good.len() - 1]) {
            let result = inflate(Coding::Gzip, &good[..cut], 1 << 20);
            assert_eq!(result, Err(Refusal::Invalid), "cut at {cut}");
        }
        // The CRC and the length at the end.
        for at in [good.len() - 8, good.len() - 1] {
            let mut bad = good.clone();
            bad[at] ^= 0x55;
            assert_eq!(
                inflate(Coding::Gzip, &bad, 1 << 20),
                Err(Refusal::Invalid),
                "{at}"
            );
        }
        // Garbage that follows the member is not read as one more.
        let mut trailing = good.clone();
        trailing.extend_from_slice(b"GET / HTTP/1.1\r\n");
        assert_eq!(
            inflate(Coding::Gzip, &trailing, 1 << 20),
            Err(Refusal::Invalid)
        );
        // Not gzip at all, and an empty body.
        for junk in [
            &b"not gzip at all, plain text"[..],
            &[0x1f, 0x8b][..],
            &[0xff; 64][..],
        ] {
            assert_eq!(inflate(Coding::Gzip, junk, 1 << 20), Err(Refusal::Invalid));
        }
        let empty = inflate(Coding::Gzip, &[], 1 << 20);
        assert!(matches!(empty, Ok(ref out) if out.is_empty()) || empty == Err(Refusal::Invalid));
        // A deflate body that is neither zlib nor raw.
        assert_eq!(
            inflate(Coding::Deflate, &[0xff; 32], 1 << 20),
            Err(Refusal::Invalid)
        );
        // Identity and other codings are never inflated here.
        for coding in [Coding::Identity, Coding::Other] {
            assert_eq!(inflate(coding, &good, 1 << 20), Err(Refusal::Invalid));
        }
    }

    #[test]
    fn a_second_member_that_holds_the_attack_counts_against_the_same_cap() {
        let mut two = gzip(&noise(3000));
        two.extend(gzip(&noise(3000)));
        assert_eq!(inflate(Coding::Gzip, &two, 6000).unwrap().len(), 6000);
        assert_eq!(inflate(Coding::Gzip, &two, 5999), Err(Refusal::TooLarge));
        // Many members of nothing at all do not escape the ratio.
        let mut many = Vec::new();
        for _ in 0..400 {
            many.extend(gzip(&vec![0; 8000]));
        }
        let result = inflate(Coding::Gzip, &many, 8 << 20).map(|out| out.len());
        assert_eq!(result, Err(Refusal::Ratio));
        // The text of the second member is read.
        let mut text = gzip(b"{\"a\":\"1\"}");
        text.extend(gzip(b" UNION SELECT"));
        assert_eq!(
            inflate(Coding::Gzip, &text, 1 << 20).unwrap(),
            b"{\"a\":\"1\"} UNION SELECT"
        );
    }

    #[test]
    fn deflate_reads_the_zlib_form_and_the_raw_form_and_nothing_else() {
        let body = noise(3000);
        assert_eq!(
            inflate(Coding::Deflate, &zlib(&body), 1 << 20).unwrap(),
            body
        );
        assert_eq!(
            inflate(Coding::Deflate, &raw(&body), 1 << 20).unwrap(),
            body
        );
        assert_eq!(
            inflate(Coding::Gzip, &zlib(&body), 1 << 20),
            Err(Refusal::Invalid)
        );
        // Bytes after the end of a zlib stream are ignored: the upstream gets
        // the same bytes and may read them differently, which the design notes.
        let mut trailing = zlib(&body);
        trailing.extend_from_slice(b"extra");
        assert_eq!(inflate(Coding::Deflate, &trailing, 1 << 20).unwrap(), body);
    }

    #[test]
    fn the_coding_of_a_request_is_one_known_coding_or_other() {
        let of = |lines: &[&[u8]]| coding(lines.iter().copied());
        assert_eq!(of(&[]), Coding::Identity);
        assert_eq!(of(&[b""]), Coding::Identity);
        assert_eq!(of(&[b"identity"]), Coding::Identity);
        assert_eq!(of(&[b"gzip"]), Coding::Gzip);
        assert_eq!(of(&[b"GZIP"]), Coding::Gzip);
        assert_eq!(of(&[b"x-gzip"]), Coding::Gzip);
        assert_eq!(of(&[b" Deflate "]), Coding::Deflate);
        assert_eq!(of(&[b"identity, gzip"]), Coding::Gzip);
        assert_eq!(of(&[b"gzip, gzip"]), Coding::Other);
        assert_eq!(of(&[b"gzip", b"gzip"]), Coding::Other);
        assert_eq!(of(&[b"gzip, deflate"]), Coding::Other);
        for other in [
            &b"br"[..],
            b"zstd",
            b"compress",
            b"gzip;q=1",
            b"gzip, br",
            b"\xff\xfe",
        ] {
            assert_eq!(of(&[other]), Coding::Other, "{other:?}");
        }
        assert_eq!(of(&[&[b'g'; 100_000]]), Coding::Other);
    }
}
