//! Inspection of the WebSocket messages that a client sends after the 101
//! (experimental). It is on only for a route with a
//! `ws-message` block.
//!
//! The driver sits in `request_body_filter`: after the upgrade Pingora hands
//! every client byte of the tunnel to that hook as an upgraded body, and the
//! bytes that the hook leaves in the body are the bytes that the upstream gets.
//! The [`Tunnel`] feeds them to the frame [`Parser`](crate::ws::Parser),
//! holds the frames of a data message until the message is whole and its text
//! or bytes passed the detectors, and only then releases them. Control frames
//! go on at once. A message that is refused is never sent.
//!
//! This module has no I/O besides the close frame that [`filter`] writes to the
//! client. The state machine has no clock of its own: the caller says what time
//! it is.

use crate::{
    AuditRecord,
    metrics::Metrics,
    ws::{Event, Parser, ProtocolError},
};
use arkgate_engine::{
    Engine, Mode,
    ir::{WsRoute, WsUninspectable},
    sqli, xss,
};
use bytes::Bytes;
use pingora::{Error, ErrorType, Result, proxy::Session};
use std::{
    sync::atomic::{AtomicUsize, Ordering},
    time::{Duration, Instant},
};

/// What all tunnels of the process may hold at one time, as capacity of their
/// buffers. A tunnel that cannot take more is closed.
pub const PROCESS_CAP: usize = 256 << 20;

/// What the tunnels of one client address may hold together. One client that
/// keeps nearly complete messages open on many connections takes this much and
/// no more, so the other clients keep their share of [`PROCESS_CAP`]. A client
/// behind a shared address (a NAT, a proxy that is not trusted for the client
/// address) shares this budget with everybody behind that address. With the
/// default `max-message-bytes` of 256 KiB a connection holds at most about 768
/// KiB, so about 40 connections with an open message fit under one address.
pub const CLIENT_CAP: usize = 32 << 20;

/// The most frame headers and spare room that a tunnel may hold beyond its
/// message and frame limits.
const SLACK: usize = 64 << 10;

/// Buffers that grew over this size are given back after a message.
const KEEP: usize = 16 << 10;

/// The close frame that the client gets when a message is refused: status
/// 1008, policy violation, with no text.
const CLOSE_POLICY: [u8; 4] = [0x88, 0x02, 0x03, 0xf0];

/// The close frame for a connection that the proxy could not go on with: status
/// 1011, internal error.
const CLOSE_INTERNAL: [u8; 4] = [0x88, 0x02, 0x03, 0xf3];

/// How long the close frame may take to reach the client.
const CLOSE_WRITE: Duration = Duration::from_secs(1);

/// At most this many distinct notes of a shadow match per connection.
const MAX_NOTES: usize = 8;

pub const REASON_SQLI: &str = "WS_SQLI";
pub const REASON_XSS: &str = "WS_XSS";
pub const REASON_MALFORMED: &str = "WS_MALFORMED";
pub const REASON_OVER_LIMIT: &str = "WS_OVER_LIMIT";
pub const REASON_RATE: &str = "WS_RATE";
pub const REASON_DEADLINE: &str = "WS_DEADLINE";
pub const REASON_BUDGET: &str = "WS_BUDGET";
pub const REASON_UNINSPECTED: &str = "WS_UNINSPECTED";
pub const REASON_EXTENSION: &str = "WS_EXTENSION";

static HELD: AtomicUsize = AtomicUsize::new(0);

/// A client address. An IPv6 address counts by its /64, which one subscriber
/// has whole.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ClientKey(u128);

impl ClientKey {
    pub fn of(ip: std::net::IpAddr) -> Self {
        match ip.to_canonical() {
            std::net::IpAddr::V4(ip) => Self(u128::from(u32::from(ip))),
            // The low 64 bits are free in an IPv6 key, and an IPv4 key is
            // below 2^32: bit 63 keeps the two families apart and merges no
            // two networks.
            std::net::IpAddr::V6(ip) => Self((u128::from(ip) >> 64 << 64) | (1 << 63)),
        }
    }
}

/// What each client address holds now. An address that holds nothing is not
/// in the map, so its size follows the clients that hold something.
fn clients() -> &'static std::sync::Mutex<std::collections::HashMap<ClientKey, usize>> {
    static CLIENTS: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<ClientKey, usize>>,
    > = std::sync::OnceLock::new();
    CLIENTS.get_or_init(Default::default)
}

/// Why a take failed: the client has its share or the process is full.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Full {
    Client,
    Process,
}

fn take(client: Option<ClientKey>, bytes: usize) -> std::result::Result<(), Full> {
    let mut map = clients()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(key) = client {
        let held = map.get(&key).copied().unwrap_or(0);
        if held
            .checked_add(bytes)
            .is_none_or(|total| total > CLIENT_CAP)
        {
            return Err(Full::Client);
        }
    }
    HELD.try_update(Ordering::AcqRel, Ordering::Acquire, |held| {
        held.checked_add(bytes)
            .filter(|total| *total <= PROCESS_CAP)
    })
    .map_err(|_| Full::Process)?;
    if let Some(key) = client {
        *map.entry(key).or_insert(0) += bytes;
    }
    Ok(())
}

fn give(client: Option<ClientKey>, bytes: usize) {
    let _ = HELD.try_update(Ordering::AcqRel, Ordering::Acquire, |held| {
        Some(held.saturating_sub(bytes))
    });
    if let Some(key) = client {
        let mut map = clients()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(held) = map.get_mut(&key) {
            *held = held.saturating_sub(bytes);
            if *held == 0 {
                map.remove(&key);
            }
        }
    }
}

/// The bytes that one client address holds in tunnels now.
pub fn held_by(client: ClientKey) -> usize {
    clients()
        .lock()
        .map_or(0, |map| map.get(&client).copied().unwrap_or(0))
}

/// The bytes that all tunnels hold now.
pub fn held() -> usize {
    HELD.load(Ordering::Acquire)
}

/// The fixed list of what the metrics count., Audit and metrics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Counter {
    Inspected,
    ShadowMatched,
    Blocked,
    Malformed,
    OverLimit,
    RateLimited,
    CloseAfterError,
    /// A connection that was refused because its client address holds its
    /// whole share.
    ClientBudget,
    /// A connection on which the inspection ended and the tunnel passes the
    /// rest unseen (`on-uninspectable "pass"` or shadow mode).
    UninspectedPass,
}

/// The number of counters.
pub const COUNTERS: usize = 9;

impl Counter {
    pub const ALL: [Counter; COUNTERS] = [
        Counter::Inspected,
        Counter::ShadowMatched,
        Counter::Blocked,
        Counter::Malformed,
        Counter::OverLimit,
        Counter::RateLimited,
        Counter::CloseAfterError,
        Counter::ClientBudget,
        Counter::UninspectedPass,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Counter::Inspected => "inspected",
            Counter::ShadowMatched => "shadow_matched",
            Counter::Blocked => "blocked",
            Counter::Malformed => "malformed",
            Counter::OverLimit => "over_limit",
            Counter::RateLimited => "rate_limited",
            Counter::CloseAfterError => "close_after_error",
            Counter::ClientBudget => "client_budget",
            Counter::UninspectedPass => "uninspected_pass",
        }
    }

    fn index(self) -> usize {
        self as usize
    }
}

/// A message that was refused: the connection ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stop {
    /// The proxy could not keep the bytes of the stream (no memory): the
    /// client gets 1011 and not 1008.
    pub internal: bool,
    pub reason: &'static str,
    pub counter: Counter,
}

/// What the read timeout of the client side has to be after this step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Timeout {
    Keep,
    /// The time left for the message that is arriving.
    Within(Duration),
    /// Back to what it was before the first message began.
    Restore,
}

/// The result of one chunk of client bytes.
#[derive(Debug)]
pub struct Step {
    /// The bytes for the upstream. Empty when everything is held.
    pub forward: Vec<u8>,
    pub stop: Option<Stop>,
    pub timeout: Timeout,
}

/// Why a chunk cannot go on as it is.
#[derive(Clone, Copy)]
enum Fault {
    Detected(&'static str),
    Limit(&'static str, Counter),
}

/// The limits of a route, in the types that the tunnel uses.
#[derive(Clone, Debug)]
pub struct Limits {
    pub mode: Mode,
    pub max_frame: usize,
    pub max_message: u64,
    pub max_fragments: u64,
    pub deadline: Duration,
    pub rate: u32,
    pub uninspectable: WsUninspectable,
}

impl Limits {
    pub fn of(route: &WsRoute) -> Self {
        Self {
            mode: route.mode,
            max_frame: usize::try_from(route.max_frame_bytes).unwrap_or(usize::MAX),
            max_message: route.max_message_bytes,
            max_fragments: u64::from(route.max_fragments),
            deadline: Duration::from_millis(route.deadline_ms),
            rate: route.rate,
            uninspectable: route.on_uninspectable,
        }
    }

    /// What one connection may hold: a message as raw frames, the same message
    /// assembled, a frame that arrives, and the room for headers.
    fn cap(&self) -> usize {
        let message = usize::try_from(self.max_message).unwrap_or(usize::MAX);
        message
            .saturating_mul(2)
            .saturating_add(self.max_frame.saturating_mul(3))
            .saturating_add(SLACK)
    }
}

/// The state of one upgraded connection of a route with `ws-message`.
pub struct Tunnel {
    limits: Limits,
    parser: Parser,
    /// Bytes of the frame that is arriving, from the stream offset `base`.
    partial: Vec<u8>,
    /// Capacity of `partial` while `feed` has it out of the struct.
    lent: usize,
    base: u64,
    /// The frames of the data message that is open, as the client sent them.
    held: Vec<u8>,
    /// The same message, unmasked and joined.
    message: Vec<u8>,
    /// When the first byte of what is in progress arrived.
    open_since: Option<Instant>,
    within: bool,
    window_start: Option<Instant>,
    window_count: u32,
    /// What this tunnel has taken from the budget of the process.
    reserved: usize,
    client: Option<ClientKey>,
    /// The last refusal of the budget was the share of the client.
    client_full: bool,
    /// After a message that could not be inspected on a route that lets it
    /// pass: nothing is looked at any more.
    passing: bool,
    stopped: Option<Stop>,
    counts: [u32; COUNTERS],
    notes: Vec<&'static str>,
}

impl Tunnel {
    pub fn new(limits: Limits) -> Self {
        Self::for_client(limits, None)
    }

    /// A tunnel of a client address, which shares [`CLIENT_CAP`] with the
    /// other tunnels of that address.
    pub fn for_client(limits: Limits, client: Option<ClientKey>) -> Self {
        // A control frame in the middle of a message is not a message, but
        // the parser limits them too. The rate limit counts them as well.
        let controls = u64::from(limits.rate);
        let parser = Parser::new(
            limits.max_frame,
            limits.max_message,
            limits.max_fragments,
            controls,
        );
        Self {
            limits,
            parser,
            partial: Vec::new(),
            lent: 0,
            base: 0,
            held: Vec::new(),
            message: Vec::new(),
            open_since: None,
            within: false,
            window_start: None,
            window_count: 0,
            reserved: 0,
            client,
            client_full: false,
            passing: false,
            stopped: None,
            counts: [0; COUNTERS],
            notes: Vec::new(),
        }
    }

    /// The counts since the last call, to hand to the metrics.
    pub fn take_counts(&mut self) -> [u32; COUNTERS] {
        std::mem::take(&mut self.counts)
    }

    /// The reasons of a shadow match or of a message that passed
    /// uninspected, since the last call.
    pub fn take_notes(&mut self) -> Vec<&'static str> {
        std::mem::take(&mut self.notes)
    }

    /// Whether the connection was refused or the tunnel passes bytes on.
    pub fn is_stopped(&self) -> bool {
        self.stopped.is_some()
    }

    fn count(&mut self, counter: Counter) {
        let slot = &mut self.counts[counter.index()];
        *slot = slot.saturating_add(1);
    }

    fn note(&mut self, reason: &'static str) {
        if self.notes.len() < MAX_NOTES && !self.notes.contains(&reason) {
            self.notes.push(reason);
        }
    }

    fn current(&self) -> usize {
        self.partial
            .capacity()
            .saturating_add(self.lent)
            .saturating_add(self.held.capacity())
            .saturating_add(self.message.capacity())
            .saturating_add(self.parser.held_capacity())
    }

    /// Makes room in the budget for `extra` more bytes on top of what the
    /// buffers hold now. False when the connection or the process is full.
    fn charge(&mut self, extra: usize) -> bool {
        let want = self.current().saturating_add(extra);
        if want > self.limits.cap() {
            return false;
        }
        if want > self.reserved {
            match take(self.client, want - self.reserved) {
                Ok(()) => {}
                Err(full) => {
                    self.client_full = full == Full::Client;
                    return false;
                }
            }
            self.reserved = want;
        }
        true
    }

    /// Gives back what the buffers no longer hold.
    fn settle(&mut self) {
        let now = self.current();
        if now < self.reserved {
            give(self.client, self.reserved - now);
            self.reserved = now;
        }
    }

    fn late(&self, now: Instant) -> bool {
        self.open_since
            .is_some_and(|since| now.saturating_duration_since(since) > self.limits.deadline)
    }

    /// One more message or control frame in the window of one second. The rate
    /// is a limit and not an inspection failure: past it the connection is
    /// closed, whatever `on-uninspectable` says. In shadow mode it is recorded
    /// and the connection goes on with the limit still counting.
    fn limited(&mut self, now: Instant) -> std::result::Result<(), Fault> {
        if self.rate(now) {
            return Ok(());
        }
        if self.limits.mode == Mode::Shadow {
            self.count(Counter::RateLimited);
            self.note(REASON_RATE);
            return Ok(());
        }
        Err(Fault::Limit(REASON_RATE, Counter::RateLimited))
    }

    fn rate(&mut self, now: Instant) -> bool {
        match self.window_start {
            Some(start) if now.saturating_duration_since(start) < Duration::from_secs(1) => {}
            _ => {
                self.window_start = Some(now);
                self.window_count = 0;
            }
        }
        self.window_count = self.window_count.saturating_add(1);
        self.window_count <= self.limits.rate
    }

    fn detect(&self) -> Option<&'static str> {
        if let Some(reason) = Self::scan(&self.message) {
            return Some(reason);
        }
        // WebSocket text is mostly JSON, and a JSON string can say a quote as
        // `\u0027` and a bracket as `\u003c`, which the detectors do not read
        // as the character. Applications accept JSON that a strict parser
        // refuses (a lone surrogate, trailing data, a control character, a
        // repeated key, a deep nesting), so nothing here parses JSON: a
        // scanner reads the bytes as they are.
        if self.message.contains(&b'\\') {
            return json_escapes(&self.message);
        }
        None
    }

    fn scan(bytes: &[u8]) -> Option<&'static str> {
        if sqli::detect(bytes).is_some() {
            Some(REASON_SQLI)
        } else if xss::is_xss(bytes) {
            Some(REASON_XSS)
        } else {
            None
        }
    }

    fn release(&mut self) {
        for buffer in [&mut self.held, &mut self.message] {
            buffer.clear();
            if buffer.capacity() > KEEP {
                *buffer = Vec::new();
            }
        }
    }

    /// Appends to the unfinished frame with amortised growth, so that bytes
    /// that arrive one at a time cost one copy each and not a copy of the frame.
    fn grow(buffer: &mut Vec<u8>, data: &[u8]) -> bool {
        #[cfg(test)]
        if tests::FAIL_GROW.with(std::cell::Cell::get) {
            return false;
        }
        if buffer.try_reserve(data.len()).is_err() {
            return false;
        }
        buffer.extend_from_slice(data);
        true
    }

    fn append(buffer: &mut Vec<u8>, data: &[u8]) -> bool {
        if buffer.try_reserve_exact(data.len()).is_err() {
            return false;
        }
        buffer.extend_from_slice(data);
        true
    }

    /// The bytes of a range of the stream, taken from the window.
    fn slice<'w>(&self, window: &'w [u8], start: u64, end: u64) -> Option<&'w [u8]> {
        let from = usize::try_from(start.checked_sub(self.base)?).ok()?;
        let to = usize::try_from(end.checked_sub(self.base)?).ok()?;
        window.get(from..to)
    }

    fn event(
        &mut self,
        event: Event,
        window: &[u8],
        out: &mut Vec<u8>,
        now: Instant,
        end: &mut u64,
    ) -> std::result::Result<(), Fault> {
        match event {
            Event::Control {
                start,
                end: stop,
                opcode,
                ..
            } => {
                self.limited(now)?;
                let raw = self
                    .slice(window, start, stop)
                    .ok_or(Fault::Limit(REASON_MALFORMED, Counter::Malformed))?;
                // A control frame is not held: it is valid, it is short, and
                // an upstream that waits for a pong must not wait for a
                // message that is still arriving.
                out.extend_from_slice(raw);
                *end = stop;
                if opcode == 8 {
                    // The tunnel ends here. A message that was not finished
                    // is not sent.
                    self.release();
                }
            }
            Event::Frame {
                start,
                end: stop,
                payload,
                ..
            } => {
                if self.late(now) {
                    return Err(Fault::Limit(REASON_DEADLINE, Counter::OverLimit));
                }
                let raw = self
                    .slice(window, start, stop)
                    .ok_or(Fault::Limit(REASON_MALFORMED, Counter::Malformed))?;
                if !self.charge(raw.len().saturating_add(payload.len())) {
                    return Err(Fault::Limit(REASON_BUDGET, Counter::OverLimit));
                }
                if !Self::append(&mut self.held, raw) {
                    return Err(Fault::Limit(REASON_BUDGET, Counter::OverLimit));
                }
                // The frame is in `held` from here on, so the bytes after it
                // are what is left of the window.
                *end = stop;
                if !Self::append(&mut self.message, &payload) {
                    return Err(Fault::Limit(REASON_BUDGET, Counter::OverLimit));
                }
            }
            Event::MessageEnd { .. } => {
                self.limited(now)?;
                if let Some(reason) = self.detect() {
                    if self.limits.mode == Mode::Shadow {
                        self.count(Counter::ShadowMatched);
                        self.note(reason);
                    } else {
                        return Err(Fault::Detected(reason));
                    }
                } else {
                    self.count(Counter::Inspected);
                }
                out.extend_from_slice(&self.held);
                self.release();
            }
        }
        Ok(())
    }

    /// Decides what a fault does: the connection ends, or the tunnel stops
    /// looking and passes everything on. The second is the shadow mode and
    /// the `pass` choice of the route, and it is noted in the audit.
    fn fault(&mut self, fault: Fault, window: &[u8], out: &mut Vec<u8>, end: u64) -> Option<Stop> {
        let (reason, counter) = match fault {
            Fault::Detected(reason) => (reason, Counter::Blocked),
            Fault::Limit(reason, counter) => (reason, counter),
        };
        let detected = matches!(fault, Fault::Detected(_));
        let budget = reason == REASON_BUDGET;
        let pass = !detected
            && reason != REASON_RATE
            && !budget
            && (self.limits.mode == Mode::Shadow
                || self.limits.uninspectable == WsUninspectable::Pass);
        let pass = pass || (budget && self.limits.mode == Mode::Shadow);
        self.count(counter);
        if budget && self.client_full {
            self.count(Counter::ClientBudget);
        }
        if pass {
            self.count(Counter::UninspectedPass);
            self.note(reason);
            self.note(REASON_UNINSPECTED);
            // What the tunnel holds and what follows the last whole event
            // go on as they are.
            out.extend_from_slice(&self.held);
            let from = end
                .checked_sub(self.base)
                .and_then(|from| usize::try_from(from).ok())
                .unwrap_or(0);
            out.extend_from_slice(window.get(from..).unwrap_or(&[]));
            self.release();
            self.partial = Vec::new();
            self.passing = true;
            return None;
        }
        let stop = Stop {
            internal: false,
            reason,
            counter,
        };
        self.stopped = Some(stop);
        self.release();
        self.partial = Vec::new();
        Some(stop)
    }

    /// Takes one chunk of what the client sent after the 101.
    pub fn feed(&mut self, chunk: &[u8], now: Instant) -> Step {
        if let Some(stop) = self.stopped {
            return Step {
                forward: Vec::new(),
                stop: Some(stop),
                timeout: Timeout::Keep,
            };
        }
        if self.passing {
            return Step {
                forward: chunk.to_vec(),
                stop: None,
                timeout: Timeout::Keep,
            };
        }
        let mut out = Vec::new();
        if self.open_since.is_none() && !chunk.is_empty() {
            self.open_since = Some(now);
        }
        // The window is what the stream holds from `base`: the unfinished
        // frame of the last read and this chunk. The parser has seen the
        // unfinished part already, so it gets the chunk only. The chunk is
        // appended to the buffer that is there (amortised growth), and a chunk
        // that meets no unfinished frame is not copied at all.
        let mut joined = std::mem::take(&mut self.partial);
        self.lent = joined.capacity();
        if !joined.is_empty() && !Self::grow(&mut joined, chunk) {
            // The bytes of the unfinished frame are in `joined` and cannot
            // take more. Passing the chunk on would leave out what came before
            // it, and the stream would go on corrupted: the connection ends.
            self.count(Counter::OverLimit);
            let stop = Stop {
                internal: true,
                reason: REASON_BUDGET,
                counter: Counter::OverLimit,
            };
            self.stopped = Some(stop);
            self.release();
            return self.finish(out, Some(stop), now);
        }
        self.lent = joined.capacity();
        let window: &[u8] = if joined.is_empty() { chunk } else { &joined };
        let mut end = self.base;
        if self.late(now) {
            let stop = self.fault(
                Fault::Limit(REASON_DEADLINE, Counter::OverLimit),
                window,
                &mut out,
                end,
            );
            return self.finish(out, stop, now);
        }
        // Every event has a range in the stream: the window starts at `base`.
        // Events of one chunk are at most one per six bytes.
        let mut events = Vec::new();
        let result = self.parser.feed(chunk, |event| events.push(event));
        for event in events {
            if let Err(fault) = self.event(event, window, &mut out, now, &mut end) {
                let stop = self.fault(fault, window, &mut out, end);
                return self.finish(out, stop, now);
            }
        }
        if let Some(error) = result.error {
            let counter = match error {
                ProtocolError::FrameTooLarge
                | ProtocolError::MessageTooLarge
                | ProtocolError::LengthTooLarge
                | ProtocolError::TooManyFragments
                | ProtocolError::TooManyControls => Counter::OverLimit,
                _ => Counter::Malformed,
            };
            let reason = if counter == Counter::OverLimit {
                REASON_OVER_LIMIT
            } else {
                REASON_MALFORMED
            };
            let stop = self.fault(Fault::Limit(reason, counter), window, &mut out, end);
            return self.finish(out, stop, now);
        }
        // What follows the last whole frame is the start of the next one.
        let from = end
            .checked_sub(self.base)
            .and_then(|from| usize::try_from(from).ok())
            .filter(|from| *from <= window.len())
            .unwrap_or(window.len());
        let tail_len = window.len() - from;
        let bounded = tail_len <= self.limits.max_frame.saturating_add(16);
        if !bounded || !self.charge(tail_len) {
            let stop = self.fault(
                Fault::Limit(REASON_BUDGET, Counter::OverLimit),
                window,
                &mut out,
                end,
            );
            return self.finish(out, stop, now);
        }
        self.base = end;
        if joined.is_empty() {
            let mut tail = Vec::new();
            if tail_len > 0 {
                if tail.try_reserve_exact(tail_len).is_err() {
                    let stop = self.fault(
                        Fault::Limit(REASON_BUDGET, Counter::OverLimit),
                        window,
                        &mut out,
                        end,
                    );
                    return self.finish(out, stop, now);
                }
                tail.extend_from_slice(&chunk[from..]);
            }
            self.partial = tail;
        } else {
            joined.drain(..from);
            if joined.capacity() > KEEP && joined.len() < joined.capacity() / 4 {
                joined.shrink_to(joined.len().max(KEEP));
            }
            self.partial = joined;
        }
        self.finish(out, None, now)
    }

    fn finish(&mut self, forward: Vec<u8>, stop: Option<Stop>, now: Instant) -> Step {
        self.lent = 0;
        self.settle();
        if stop.is_some() {
            self.within = false;
            return Step {
                forward: Vec::new(),
                stop,
                timeout: Timeout::Keep,
            };
        }
        if self.passing || (self.partial.is_empty() && self.held.is_empty()) {
            self.open_since = None;
            let was = std::mem::replace(&mut self.within, false);
            return Step {
                forward,
                stop: None,
                timeout: if was { Timeout::Restore } else { Timeout::Keep },
            };
        }
        let left = self
            .open_since
            .map(|since| {
                self.limits
                    .deadline
                    .saturating_sub(now.saturating_duration_since(since))
            })
            .unwrap_or(self.limits.deadline)
            .max(Duration::from_millis(1));
        self.within = true;
        Step {
            forward,
            stop: None,
            timeout: Timeout::Within(left),
        }
    }
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        give(self.client, self.reserved);
    }
}

/// Decodes the backslash escapes of `input` onto `out`, leniently: `\uXXXX`
/// (a surrogate pair joined, a lone surrogate or a bad pair replaced by
/// U+FFFD), `\" \\ \/ \b \f \n \r \t`, and for any other escape the
/// character after the backslash. A backslash at the end stays. The output is
/// never longer than the input: no escape grows when decoded.
pub fn decode_escapes(input: &[u8], out: &mut Vec<u8>) {
    fn hex4(bytes: &[u8]) -> Option<u32> {
        let digits = bytes.get(..4)?;
        let text = std::str::from_utf8(digits).ok()?;
        if !text.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        u32::from_str_radix(text, 16).ok()
    }
    let mut at = 0;
    while at < input.len() {
        let byte = input[at];
        if byte != b'\\' {
            out.push(byte);
            at += 1;
            continue;
        }
        let Some(&next) = input.get(at + 1) else {
            out.push(byte);
            break;
        };
        at += 2;
        let plain = match next {
            // A line continuation (JSON5 and the readers like it) is nothing:
            // LF, CR, CRLF, U+2028 and U+2029.
            b'\n' => continue,
            b'\r' => {
                if input.get(at) == Some(&b'\n') {
                    at += 1;
                }
                continue;
            }
            0xe2 if matches!(input.get(at..at + 2), Some([0x80, 0xa8 | 0xa9])) => {
                at += 2;
                continue;
            }
            // `\xNN` is the character U+00NN, as `\u00NN` is.
            b'x' => {
                let digits = input
                    .get(at..at + 2)
                    .filter(|d| d.iter().all(u8::is_ascii_hexdigit))
                    .and_then(|d| std::str::from_utf8(d).ok())
                    .and_then(|d| u8::from_str_radix(d, 16).ok());
                let Some(code) = digits else {
                    out.push(b'x');
                    continue;
                };
                at += 2;
                let mut buffer = [0u8; 4];
                out.extend_from_slice(char::from(code).encode_utf8(&mut buffer).as_bytes());
                continue;
            }
            b'b' => 0x08,
            b'f' => 0x0c,
            b'n' => b'\n',
            b'r' => b'\r',
            b't' => b'\t',
            b'u' => {
                let Some(unit) = hex4(&input[at..]) else {
                    out.push(b'u');
                    continue;
                };
                at += 4;
                let code = if (0xd800..0xdc00).contains(&unit) {
                    let low = (input.get(at) == Some(&b'\\') && input.get(at + 1) == Some(&b'u'))
                        .then(|| hex4(&input[at + 2..]))
                        .flatten()
                        .filter(|low| (0xdc00..0xe000).contains(low));
                    match low {
                        Some(low) => {
                            at += 6;
                            0x10000 + ((unit - 0xd800) << 10) + (low - 0xdc00)
                        }
                        None => 0xfffd,
                    }
                } else if (0xdc00..0xe000).contains(&unit) {
                    0xfffd
                } else {
                    unit
                };
                let ch = char::from_u32(code).unwrap_or('\u{fffd}');
                let mut buffer = [0u8; 4];
                out.extend_from_slice(ch.encode_utf8(&mut buffer).as_bytes());
                continue;
            }
            other => other,
        };
        out.push(plain);
    }
}

/// The third pass: the message read the way a lenient reader does (JSON5,
/// JSONC). Either quote opens a run that only the same quote closes, a
/// backslash escapes the next character inside a run, and outside a run `//`
/// to the end of the line and `/* ... */` are comments. An apostrophe in a
/// comment or in a double quoted string then cannot turn the other passes
/// around. One pass over the message, no recursion.
fn lenient_runs(message: &[u8], decoded: &mut Vec<u8>) -> Option<&'static str> {
    let mut at = 0;
    while at < message.len() {
        match message[at] {
            b'/' if message.get(at + 1) == Some(&b'/') => {
                at = message[at..]
                    .iter()
                    .position(|b| *b == b'\n')
                    .map_or(message.len(), |end| at + end + 1);
            }
            b'/' if message.get(at + 1) == Some(&b'*') => {
                at = message[at + 2..]
                    .windows(2)
                    .position(|w| w == b"*/")
                    .map_or(message.len(), |end| at + 2 + end + 2);
            }
            quote @ (b'"' | b'\'') => {
                let start = at + 1;
                let mut end = start;
                while end < message.len() && message[end] != quote {
                    end += if message[end] == b'\\' { 2 } else { 1 };
                }
                let end = end.min(message.len());
                let run = &message[start..end];
                if run.contains(&b'\\') {
                    decoded.clear();
                    decode_escapes(run, decoded);
                    if let Some(reason) = Tunnel::scan(decoded) {
                        return Some(reason);
                    }
                }
                at = end + 1;
            }
            _ => at += 1,
        }
    }
    None
}

/// Decodes and scans every run of `message` that starts at a `quote` and ends
/// at the next `quote` that is not escaped, or at the end when it never
/// closes. One pass, no recursion.
fn quoted_runs(message: &[u8], quote: u8, decoded: &mut Vec<u8>) -> Option<&'static str> {
    let mut at = 0;
    while let Some(open) = message[at..].iter().position(|b| *b == quote) {
        let start = at + open + 1;
        let mut end = start;
        while end < message.len() && message[end] != quote {
            end += if message[end] == b'\\' { 2 } else { 1 };
        }
        let end = end.min(message.len());
        let run = &message[start..end];
        if run.contains(&b'\\') {
            decoded.clear();
            decode_escapes(run, decoded);
            if let Some(reason) = Tunnel::scan(decoded) {
                return Some(reason);
            }
        }
        at = end + 1;
        if at >= message.len() {
            break;
        }
    }
    None
}

/// Looks at what a reader of JSON will see in a message that has escapes:
/// every string run, from a quote to the next quote that is not escaped (or to
/// the end when it never closes), decoded and given to the detectors, keys and
/// values alike and every occurrence, and then the whole message with every
/// escape decoded in place. Work and memory follow the size of the message,
/// which the tunnel bounds with `max-message-bytes`: two passes over it, a
/// decoded copy never longer than the original, no recursion.
fn json_escapes(message: &[u8]) -> Option<&'static str> {
    let mut decoded = Vec::new();
    // Strings in double quotes, strings in single quotes for the readers that
    // take them, and then the message read the way a lenient reader does
    // (comments, either quote): three passes for the runs, each of which can
    // only add a detection, then the decoded copy once for the whole message
    // and once more for each of [`NESTED_ROUNDS`].
    for quote in *b"\"'" {
        if let Some(reason) = quoted_runs(message, quote, &mut decoded) {
            return Some(reason);
        }
    }
    if let Some(reason) = lenient_runs(message, &mut decoded) {
        return Some(reason);
    }
    // A string can hold JSON of its own, with its escapes escaped once more
    // (`"{\"q\":\"\\u0027 OR 1=1\"}"`), and an application that reads the inner
    // text sees the character. Each round is never longer than the one
    // before, so the work stays within [`NESTED_ROUNDS`] passes.
    let mut text = Vec::new();
    decode_escapes(message, &mut text);
    for _ in 0..NESTED_ROUNDS {
        if let Some(reason) = Tunnel::scan(&text) {
            return Some(reason);
        }
        if !text.contains(&b'\\') {
            return None;
        }
        decoded.clear();
        decode_escapes(&text, &mut decoded);
        if decoded == text {
            return None;
        }
        std::mem::swap(&mut text, &mut decoded);
    }
    Tunnel::scan(&text)
}

/// How many times the escapes of a whole message are decoded again after the
/// first time, for JSON that is carried as a string inside JSON.
const NESTED_ROUNDS: usize = 2;

/// The `ws-message` block of the route that the request matched.
pub fn route<'a>(engine: &'a Engine, id: Option<&str>) -> Option<&'a WsRoute> {
    engine
        .policy()
        .routes
        .iter()
        .find(|route| Some(route.id.as_str()) == id)
        .and_then(|route| route.ws.as_ref())
}

/// The state that the proxy keeps for a request, empty until the upgrade.
#[derive(Default)]
pub struct State {
    tunnel: Option<Box<Tunnel>>,
    /// The read timeout of the client side before the first message.
    saved: Option<Option<Duration>>,
}

impl State {
    /// The tunnel of the connection, opened at the first bytes. It is counted
    /// under the client that the request resolved, see [`client_key`].
    fn tunnel_for(
        &mut self,
        route: &WsRoute,
        audit: Option<&AuditRecord>,
        peer: Option<std::net::IpAddr>,
    ) -> &mut Tunnel {
        self.tunnel.get_or_insert_with(|| {
            Box::new(Tunnel::for_client(
                Limits::of(route),
                client_key(audit, peer),
            ))
        })
    }

    /// A refused connection: the proxy has nothing to say to the client.
    pub fn stopped(&self) -> bool {
        self.tunnel
            .as_ref()
            .is_some_and(|tunnel| tunnel.is_stopped())
    }

    /// The tunnel exists: the request is an upgraded one of a route with
    /// `ws-message`.
    pub fn open(&self) -> bool {
        self.tunnel.is_some()
    }

    /// A message is arriving under the deadline of its route.
    pub fn arriving(&self) -> bool {
        self.saved.is_some()
    }
}

/// The handshake of a route with message inspection: the extensions that the
/// client offered are not sent on, so that the upstream cannot negotiate
/// compression.
pub fn strip_extensions(request: &mut pingora::http::RequestHeader) {
    request.remove_header("sec-websocket-extensions");
}

/// An upstream that answers with an extension that nobody offered is refused.
pub fn check_handshake(
    response: &pingora::http::ResponseHeader,
    audit: Option<&mut AuditRecord>,
) -> Result<()> {
    if response.headers.contains_key("sec-websocket-extensions") {
        if let Some(audit) = audit
            && !audit
                .reasons
                .iter()
                .any(|reason| reason == REASON_EXTENSION)
        {
            audit.reasons.push(REASON_EXTENSION.into());
        }
        return Err(Error::explain(
            ErrorType::Custom(REASON_EXTENSION),
            "the upstream negotiated a WebSocket extension",
        ));
    }
    Ok(())
}

/// The address that a tunnel is counted under: the client that the request
/// resolved (behind a trusted ingress that is the user and not the load
/// balancer), and the peer of the connection only when there is no record.
pub fn client_key(
    audit: Option<&AuditRecord>,
    peer: Option<std::net::IpAddr>,
) -> Option<ClientKey> {
    audit.map(|audit| audit.client).or(peer).map(ClientKey::of)
}

/// Runs one piece of the client body of an upgraded request through the
/// tunnel. `route` is the `ws-message` block of the matched route, or `None`
/// for a route without one, which this does nothing for.
pub async fn filter(
    state: &mut State,
    session: &mut Session,
    body: &mut Option<Bytes>,
    route: Option<&WsRoute>,
    metrics: &Metrics,
    audit: Option<&mut AuditRecord>,
) -> Result<()> {
    let Some(route) = route else {
        return Ok(());
    };
    let Some(data) = body.take() else {
        // The client ended the stream. What is held is not a whole message and
        // is not sent.
        return Ok(());
    };
    if !session.was_upgraded() {
        // Bytes of the tunnel before the 101 cannot be framed. Refuse them.
        if data.is_empty() {
            *body = Some(data);
            return Ok(());
        }
        return Err(Error::explain(
            ErrorType::Custom(REASON_MALFORMED),
            "WebSocket bytes before the upgrade",
        ));
    }
    let peer = session
        .client_addr()
        .and_then(|address| address.as_inet())
        .map(|address| address.ip());
    let tunnel = state.tunnel_for(route, audit.as_deref(), peer);
    let step = tunnel.feed(&data, Instant::now());
    let counts = tunnel.take_counts();
    let notes = tunnel.take_notes();
    for counter in Counter::ALL {
        for _ in 0..counts[counter.index()] {
            metrics.ws_message(counter.label());
        }
    }
    if let Some(audit) = audit {
        for note in notes {
            if !audit.shadow_reasons.iter().any(|reason| reason == note) {
                audit.shadow_reasons.push(note.into());
            }
        }
        if audit.decision == "allow" && !audit.shadow_reasons.is_empty() {
            audit.decision = "shadow";
        }
        if let Some(stop) = step.stop {
            audit.decision = "block";
            if !audit.reasons.iter().any(|reason| reason == stop.reason) {
                audit.reasons.push(stop.reason.into());
            }
        }
    }
    match step.timeout {
        Timeout::Keep => {}
        Timeout::Within(left) => {
            if state.saved.is_none() {
                state.saved = Some(session.get_read_timeout());
            }
            session.set_read_timeout(Some(left));
        }
        Timeout::Restore => {
            if let Some(saved) = state.saved.take() {
                session.set_read_timeout(saved);
            }
        }
    }
    if let Some(stop) = step.stop {
        metrics.ws_message(Counter::CloseAfterError.label());
        // The close frame is a frame of the server: it has no mask.
        let write = session.write_response_body(
            Some(Bytes::from_static(if stop.internal {
                &CLOSE_INTERNAL
            } else {
                &CLOSE_POLICY
            })),
            false,
        );
        let _ = tokio::time::timeout(CLOSE_WRITE, write).await;
        return Err(Error::explain(
            ErrorType::Custom(stop.reason),
            "WebSocket message refused",
        ));
    }
    // An empty body is not the end: Pingora sends nothing and waits.
    *body = Some(Bytes::from(step.forward));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    thread_local! {
        pub(super) static FAIL_GROW: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    fn limits() -> Limits {
        Limits {
            mode: Mode::Enforce,
            max_frame: 4096,
            max_message: 1 << 16,
            max_fragments: 16,
            deadline: Duration::from_secs(30),
            rate: 10_000,
            uninspectable: WsUninspectable::Block,
        }
    }

    /// One masked client frame.
    fn frame(fin: bool, opcode: u8, payload: &[u8], mask: [u8; 4]) -> Vec<u8> {
        let mut out = vec![(u8::from(fin) << 7) | opcode];
        match payload.len() {
            n @ 0..=125 => out.push(0x80 | n as u8),
            n @ 126..=0xffff => {
                out.push(0x80 | 126);
                out.extend_from_slice(&(n as u16).to_be_bytes());
            }
            n => {
                out.push(0x80 | 127);
                out.extend_from_slice(&(n as u64).to_be_bytes());
            }
        }
        out.extend_from_slice(&mask);
        out.extend(payload.iter().enumerate().map(|(i, b)| b ^ mask[i & 3]));
        out
    }

    #[derive(Debug, PartialEq, Eq)]
    struct Outcome {
        forward: Vec<u8>,
        stop: Option<&'static str>,
        counts: [u32; COUNTERS],
    }

    /// Feeds `stream` cut at `cuts` (offsets, ascending) to a new tunnel.
    fn run(stream: &[u8], cuts: &[usize], limits: Limits) -> Outcome {
        let mut tunnel = Tunnel::new(limits);
        let now = Instant::now();
        let mut forward = Vec::new();
        let mut stop = None;
        let mut counts = [0u32; COUNTERS];
        let mut at = 0;
        for end in cuts.iter().copied().chain([stream.len()]) {
            if end < at || end > stream.len() {
                continue;
            }
            let step = tunnel.feed(&stream[at..end], now);
            at = end;
            forward.extend_from_slice(&step.forward);
            for (total, add) in counts.iter_mut().zip(tunnel.take_counts()) {
                *total += add;
            }
            if let Some(found) = step.stop {
                stop = Some(found.reason);
                break;
            }
        }
        Outcome {
            forward,
            stop,
            counts,
        }
    }

    fn clean_stream() -> Vec<u8> {
        let mut stream = Vec::new();
        stream.extend(frame(true, 1, b"{\"hello\":\"world\"}", [1, 2, 3, 4]));
        stream.extend(frame(true, 9, b"ping", [9, 8, 7, 6]));
        stream.extend(frame(false, 1, b"first part ", [5, 6, 7, 8]));
        stream.extend(frame(false, 0, b"second part ", [0, 0, 0, 0]));
        stream.extend(frame(true, 0, b"last part", [0x80, 0x40, 0x20, 0x10]));
        stream.extend(frame(true, 2, &[7u8; 300], [3, 1, 4, 1]));
        stream.extend(frame(true, 1, &[b'a'; 1000], [2, 7, 1, 8]));
        stream
    }

    fn hostile_stream() -> (Vec<u8>, usize) {
        let mut stream = Vec::new();
        stream.extend(frame(true, 1, b"fine", [1, 2, 3, 4]));
        stream.extend(frame(true, 9, b"ping", [4, 3, 2, 1]));
        let before = stream.len();
        stream.extend(frame(false, 1, b"id=1' OR ", [9, 9, 9, 9]));
        stream.extend(frame(true, 0, b"'1'='1' -- ", [0x13, 0x37, 0xc0, 0xde]));
        stream.extend(frame(true, 1, b"after", [1, 1, 1, 1]));
        (stream, before)
    }

    #[test]
    fn the_same_stream_gives_the_same_result_at_every_split() {
        let stream = clean_stream();
        let whole = run(&stream, &[], limits());
        assert_eq!(whole.stop, None);
        assert_eq!(whole.forward, stream, "everything is forwarded in order");
        assert_eq!(whole.counts[Counter::Inspected.index()], 4);
        let bytes: Vec<usize> = (1..stream.len()).collect();
        assert_eq!(run(&stream, &bytes, limits()), whole, "one byte at a time");
        for cut in 1..stream.len() {
            assert_eq!(run(&stream, &[cut], limits()), whole, "one split at {cut}");
        }
    }

    #[test]
    fn a_control_frame_inside_a_message_goes_on_at_once_at_every_split() {
        let mut stream = Vec::new();
        stream.extend(frame(false, 1, b"first ", [5, 6, 7, 8]));
        stream.extend(frame(true, 9, b"mid", [0xff, 0, 0xaa, 0x55]));
        stream.extend(frame(true, 0, b"last", [1, 2, 3, 4]));
        let whole = run(&stream, &[], limits());
        assert_eq!(whole.stop, None);
        assert_eq!(whole.forward.len(), stream.len());
        for cut in 1..stream.len() {
            assert_eq!(run(&stream, &[cut], limits()), whole, "split {cut}");
        }
        let bytes: Vec<usize> = (1..stream.len()).collect();
        assert_eq!(run(&stream, &bytes, limits()), whole);
    }

    #[test]
    fn two_splits_give_the_same_result() {
        let stream = clean_stream();
        let whole = run(&stream, &[], limits());
        for first in (1..stream.len()).step_by(7) {
            for second in (first + 1..stream.len()).step_by(13) {
                assert_eq!(run(&stream, &[first, second], limits()), whole);
            }
        }
    }

    #[test]
    fn a_hostile_message_is_refused_at_every_split() {
        let (stream, before) = hostile_stream();
        let check = |outcome: &Outcome, what: &str| {
            assert_eq!(outcome.stop, Some(REASON_SQLI), "{what}");
            // A refused connection may drop the messages that came before in
            // the same read, but never sends a byte of the hostile one or of
            // what follows it, and what it sends is a prefix of the input.
            assert!(outcome.forward.len() <= before, "{what}");
            assert_eq!(outcome.forward, stream[..outcome.forward.len()], "{what}");
        };
        check(&run(&stream, &[], limits()), "whole");
        let bytes: Vec<usize> = (1..stream.len()).collect();
        check(&run(&stream, &bytes, limits()), "one byte at a time");
        for cut in 1..stream.len() {
            check(&run(&stream, &[cut], limits()), &format!("split {cut}"));
        }
    }

    #[test]
    fn a_hostile_message_in_shadow_mode_goes_on_at_every_split() {
        let (stream, _) = hostile_stream();
        let mut shadow = limits();
        shadow.mode = Mode::Shadow;
        let whole = run(&stream, &[], shadow.clone());
        assert_eq!(whole.stop, None);
        assert_eq!(whole.forward, stream);
        assert_eq!(whole.counts[Counter::ShadowMatched.index()], 1);
        for cut in 1..stream.len() {
            assert_eq!(run(&stream, &[cut], shadow.clone()), whole, "split {cut}");
        }
    }

    #[test]
    fn what_is_inspected_is_what_the_upstream_unmasks() {
        // The split falls inside the mask and inside the payload of a frame
        // whose unmasked text is hostile. A parser that reads the held bytes
        // twice sees other text.
        let frame = frame(
            true,
            1,
            b"x' UNION SELECT password FROM users --",
            [0x5a, 0xa5, 0x3c, 0xc3],
        );
        for cut in 1..frame.len() {
            let outcome = run(&frame, &[cut], limits());
            assert_eq!(outcome.stop, Some(REASON_SQLI), "split {cut}");
            assert!(outcome.forward.is_empty(), "split {cut}");
        }
    }

    #[test]
    fn a_frame_that_arrives_slowly_is_not_copied_whole_on_every_read() {
        let payload = vec![b'a'; 4000];
        let stream = frame(true, 1, &payload, [1, 2, 3, 4]);
        let mut tunnel = Tunnel::new(limits());
        let now = Instant::now();
        let mut forward = Vec::new();
        let mut grown = 0;
        let mut last = 0;
        for byte in stream.chunks(1) {
            let step = tunnel.feed(byte, now);
            forward.extend_from_slice(&step.forward);
            let capacity = tunnel.partial.capacity();
            if capacity != last {
                grown += 1;
                last = capacity;
            }
        }
        assert_eq!(forward, stream);
        assert!(grown <= 20, "the buffer grew {grown} times for 4000 bytes");
    }

    fn open_fragment(tunnel: &mut Tunnel) -> Option<&'static str> {
        let step = tunnel.feed(
            &frame(false, 1, &[b'a'; 60_000], [1, 2, 3, 4]),
            Instant::now(),
        );
        step.stop.map(|stop| stop.reason)
    }

    fn roomy() -> Limits {
        Limits {
            max_frame: 65536,
            max_message: 1 << 20,
            ..limits()
        }
    }

    #[test]
    fn one_client_cannot_take_the_budget_of_the_others() {
        let greedy = ClientKey::of("198.51.100.1".parse().unwrap());
        let other = ClientKey::of("198.51.100.2".parse().unwrap());
        let mut open = Vec::new();
        let mut refused = None;
        for _ in 0..2000 {
            let mut tunnel = Tunnel::for_client(roomy(), Some(greedy));
            let stop = open_fragment(&mut tunnel);
            let counts = tunnel.take_counts();
            if let Some(reason) = stop {
                refused = Some((reason, counts));
                break;
            }
            open.push(tunnel);
        }
        let (reason, counts) = refused.expect("the client share is finite");
        assert_eq!(reason, REASON_BUDGET);
        assert_eq!(counts[Counter::ClientBudget.index()], 1);
        assert!(held_by(greedy) <= CLIENT_CAP);
        assert!(open.len() > 10, "{} tunnels", open.len());
        // Another address still gets its tunnels.
        let mut fine = Tunnel::for_client(roomy(), Some(other));
        assert_eq!(open_fragment(&mut fine), None);
        assert!(held_by(other) > 0);
        drop(open);
        assert_eq!(held_by(greedy), 0, "the share comes back");
        drop(fine);
        assert_eq!(held_by(other), 0);
    }

    #[test]
    fn an_ipv6_client_is_counted_by_its_64() {
        let a = ClientKey::of("2001:db8:1:2::1".parse().unwrap());
        let b = ClientKey::of("2001:db8:1:2:ffff::9".parse().unwrap());
        let c = ClientKey::of("2001:db8:1:3::1".parse().unwrap());
        assert_eq!(a, b);
        assert_ne!(a, c);
        // Two networks that differ in one bit of the prefix, whichever bit.
        for bit in 64..128u32 {
            let other = std::net::Ipv6Addr::from(
                u128::from("2001:db8:1:2::1".parse::<std::net::Ipv6Addr>().unwrap()) ^ (1 << bit),
            );
            assert_ne!(a, ClientKey::of(other.into()), "bit {bit}");
        }
        // The unspecified network is not an IPv4 address.
        assert_ne!(
            ClientKey::of("::1".parse().unwrap()),
            ClientKey::of("0.0.0.0".parse().unwrap())
        );
        assert_eq!(
            ClientKey::of("::ffff:192.0.2.1".parse().unwrap()),
            ClientKey::of("192.0.2.1".parse().unwrap())
        );
    }

    #[test]
    fn the_end_of_inspection_on_a_pass_route_is_counted() {
        let mut pass = limits();
        pass.uninspectable = WsUninspectable::Pass;
        pass.max_frame = 8;
        let stream = frame(true, 1, &[b'a'; 40], [1, 2, 3, 4]);
        let whole = run(&stream, &[], pass.clone());
        assert_eq!(whole.stop, None);
        assert_eq!(whole.forward, stream, "it goes on unseen");
        assert_eq!(whole.counts[Counter::UninspectedPass.index()], 1);
        let mut block = pass;
        block.uninspectable = WsUninspectable::Block;
        assert_eq!(run(&stream, &[], block).stop, Some(REASON_OVER_LIMIT));
    }

    #[test]
    fn json_escapes_are_decoded_before_the_detectors_look() {
        // `\u0027` is a quote and `\u003c` is `<` to whoever reads the JSON.
        let sql = br#"{"id":"1\u0027 OR \u00271\u0027=\u00271\u0027 -- "}"#;
        let xss = br#"{"note":"\u003cscript\u003ealert(1)\u003c/script\u003e"}"#;
        let nested = br#"{"a":[{"b":"x\u0027 UNION SELECT password FROM users --"}]}"#;
        let key = br#"{"x\u0027 OR 1=1 --":1}"#;
        for (text, reason) in [
            (&sql[..], REASON_SQLI),
            (&xss[..], REASON_XSS),
            (&nested[..], REASON_SQLI),
            (&key[..], REASON_SQLI),
        ] {
            let stream = frame(true, 1, text, [9, 8, 7, 6]);
            for cut in [None, Some(5), Some(stream.len() - 1)] {
                let cuts: Vec<usize> = cut.into_iter().collect();
                let outcome = run(&stream, &cuts, limits());
                assert_eq!(
                    outcome.stop,
                    Some(reason),
                    "{}",
                    String::from_utf8_lossy(text)
                );
            }
        }
        // Escapes alone are not a match.
        let fine = frame(true, 1, br#"{"name":"Zo\u00eb O\u0027Neil"}"#, [1, 2, 3, 4]);
        assert_eq!(run(&fine, &[], limits()).stop, None);
    }

    const HOSTILE: &str = r#""\u0027 OR 1=1 --""#;

    #[test]
    fn json_inside_a_json_string_is_decoded_too() {
        // One level and two levels of JSON carried as a string.
        let inner = r#"{"q":"\u0027 OR 1=1 --"}"#;
        let once = serde_json::to_string(&serde_json::json!({ "payload": inner })).unwrap();
        let twice = serde_json::to_string(&serde_json::json!({ "outer": once })).unwrap();
        for text in [once, twice] {
            let stream = frame(true, 1, text.as_bytes(), [9, 8, 7, 6]);
            assert_eq!(
                run(&stream, &[], limits()).stop,
                Some(REASON_SQLI),
                "{text}"
            );
        }
        // Benign text with backslashes at every level still passes.
        let path = serde_json::json!({ "path": "C:\\Users\\o'brien\\notes", "note": "a \\ b" });
        let once =
            serde_json::to_string(&serde_json::json!({ "payload": path.to_string() })).unwrap();
        let stream = frame(true, 1, once.as_bytes(), [9, 8, 7, 6]);
        assert_eq!(run(&stream, &[], limits()).stop, None, "{once}");
    }

    #[test]
    fn a_flaw_in_the_json_does_not_hide_an_escaped_attack() {
        let deep = format!("{}{{\"a\":{HOSTILE}}}", "[".repeat(200));
        let forms: Vec<(&str, Vec<u8>)> = vec![
            (
                "lone surrogate",
                format!(r#"{{"b":"\ud800","a":{HOSTILE}}}"#).into_bytes(),
            ),
            ("deep nesting", deep.into_bytes()),
            (
                "trailing data",
                format!(r#"{{"a":{HOSTILE}}} junk"#).into_bytes(),
            ),
            (
                "two values",
                format!("{{\"x\":1}}\n{{\"a\":{HOSTILE}}}").into_bytes(),
            ),
            ("bom", format!("\u{feff}{{\"a\":{HOSTILE}}}").into_bytes()),
            (
                "control character",
                format!("{{\"b\":\"x\u{1}y\",\"a\":{HOSTILE}}}").into_bytes(),
            ),
            (
                "trailing comma",
                format!(r#"{{"a":{HOSTILE},}}"#).into_bytes(),
            ),
            (
                "repeated key",
                format!(r#"{{"a":{HOSTILE},"a":"fine"}}"#).into_bytes(),
            ),
            ("unclosed string", br#"{"a":"\u0027 OR 1=1 --"#.to_vec()),
            (
                "escape outside a string",
                br#"x=1\u0027 OR 1=1 --"#.to_vec(),
            ),
        ];
        for (name, text) in forms {
            let stream = frame(true, 1, &text, [9, 8, 7, 6]);
            let whole = run(&stream, &[], limits());
            assert_eq!(whole.stop, Some(REASON_SQLI), "{name}");
            for cut in 1..stream.len() {
                assert_eq!(
                    run(&stream, &[cut], limits()).stop,
                    Some(REASON_SQLI),
                    "{name} at {cut}"
                );
            }
        }
    }

    #[test]
    fn a_benign_escape_still_passes_at_every_split() {
        let text = br#"{"name":"O\u0027Neil \ud83d\ude00 \ud800 \n","k":"\u003d"}"#;
        let stream = frame(true, 1, text, [1, 2, 3, 4]);
        for cut in 1..stream.len() {
            assert_eq!(run(&stream, &[cut], limits()).stop, None, "{cut}");
        }
    }

    #[test]
    fn escapes_are_decoded_leniently_and_never_grow() {
        let mut out = Vec::new();
        decode_escapes(
            br#"a\u0041\ud83d\ude00\ud800x\udc00\q\u00zz\n\/\"#,
            &mut out,
        );
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "aA\u{1f600}\u{fffd}x\u{fffd}qu00zz\n/\\"
        );
        let input = br#"\u0027\u20ac\ud83d\ude00\n\\"#;
        let mut out = Vec::new();
        decode_escapes(input, &mut out);
        assert!(out.len() <= input.len());
    }

    #[test]
    fn a_message_of_the_largest_size_made_of_escapes_is_scanned_in_bounded_time() {
        let mut text = b"\"".to_vec();
        while text.len() + 6 < (1 << 20) {
            text.extend_from_slice(br"\u0027");
        }
        let mut loose = roomy();
        loose.max_fragments = 32;
        let chunks: Vec<&[u8]> = text.chunks(60_000).collect();
        let mut stream = Vec::new();
        for (index, chunk) in chunks.iter().enumerate() {
            let opcode = if index == 0 { 1 } else { 0 };
            stream.extend(frame(
                index + 1 == chunks.len(),
                opcode,
                chunk,
                [1, 2, 3, 4],
            ));
        }
        let start = Instant::now();
        let outcome = run(&stream, &[], loose);
        assert!(
            start.elapsed() < Duration::from_secs(20),
            "{:?}",
            start.elapsed()
        );
        assert!(
            outcome.stop.is_none() || outcome.stop == Some(REASON_SQLI),
            "{:?}",
            outcome.stop
        );
        let mut out = Vec::new();
        decode_escapes(&text, &mut out);
        assert!(out.len() <= text.len());
    }

    fn pings(count: usize) -> Vec<u8> {
        (0..count)
            .flat_map(|_| frame(true, 9, b"p", [1, 2, 3, 4]))
            .collect()
    }

    #[test]
    fn the_rate_limit_closes_the_connection_whatever_pass_says() {
        let mut pass = limits();
        pass.rate = 2;
        pass.uninspectable = WsUninspectable::Pass;
        let stream = pings(5);
        for cut in std::iter::once(None).chain((1..stream.len()).map(Some)) {
            let cuts: Vec<usize> = cut.into_iter().collect();
            let outcome = run(&stream, &cuts, pass.clone());
            assert_eq!(outcome.stop, Some(REASON_RATE), "{cut:?}");
            assert_eq!(outcome.counts[Counter::UninspectedPass.index()], 0);
        }
    }

    #[test]
    fn the_rate_limit_in_shadow_is_recorded_and_inspection_goes_on() {
        let mut shadow = limits();
        shadow.mode = Mode::Shadow;
        shadow.rate = 2;
        let mut stream = pings(5);
        stream.extend(frame(true, 1, b"1' OR '1'='1' -- ", [4, 4, 4, 4]));
        let outcome = run(&stream, &[], shadow);
        assert_eq!(outcome.stop, None);
        assert_eq!(outcome.forward, stream);
        assert!(outcome.counts[Counter::RateLimited.index()] >= 3);
        assert_eq!(outcome.counts[Counter::UninspectedPass.index()], 0);
        assert_eq!(
            outcome.counts[Counter::ShadowMatched.index()],
            1,
            "the message after the limit is still looked at"
        );
    }

    #[test]
    fn a_buffer_that_cannot_grow_closes_the_connection_with_1011_in_pass_mode() {
        let mut pass = limits();
        pass.uninspectable = WsUninspectable::Pass;
        let stream = frame(true, 1, &[b'a'; 300], [1, 2, 3, 4]);
        let mut tunnel = Tunnel::new(pass);
        let now = Instant::now();
        let first = tunnel.feed(&stream[..100], now);
        assert!(first.stop.is_none());
        FAIL_GROW.with(|flag| flag.set(true));
        let second = tunnel.feed(&stream[100..200], now);
        FAIL_GROW.with(|flag| flag.set(false));
        let stop = second.stop.expect("the connection ends");
        assert!(stop.internal);
        assert!(second.forward.is_empty(), "nothing is passed on corrupted");
        assert!(tunnel.feed(&stream[200..], now).stop.is_some());
    }

    #[test]
    fn the_budget_is_counted_under_the_resolved_client_not_the_balancer() {
        let balancer: std::net::IpAddr = "10.0.0.1".parse().unwrap();
        let mut one = AuditRecord::start(crate::ListenerMode::Waf, balancer, "p".into());
        one.client = "198.51.100.10".parse().unwrap();
        let mut two = AuditRecord::start(crate::ListenerMode::Waf, balancer, "p".into());
        two.client = "198.51.100.11".parse().unwrap();
        let a = client_key(Some(&one), Some(balancer)).unwrap();
        let b = client_key(Some(&two), Some(balancer)).unwrap();
        assert_ne!(a, b, "two users behind one balancer have their own budget");
        assert_ne!(a, ClientKey::of(balancer));
        assert_eq!(
            client_key(None, Some(balancer)),
            Some(ClientKey::of(balancer)),
            "without a record the peer counts"
        );
        assert_eq!(client_key(None, None), None);
    }

    #[test]
    fn an_earlier_string_does_not_hide_an_escaped_attack_in_a_later_one() {
        // A raw quote, a comment marker or a dash in an earlier string upsets
        // the detectors on the whole message, so only the pass over each run
        // finds the attack of the next string.
        for first in ["'", "--", "/*", ";"] {
            let text = format!(r#"{{"a":"{first}","b":"\u0027 OR 1=1 --"}}"#).into_bytes();
            let stream = frame(true, 1, &text, [9, 8, 7, 6]);
            assert_eq!(
                run(&stream, &[], limits()).stop,
                Some(REASON_SQLI),
                "{first}"
            );
            for cut in 1..stream.len() {
                assert_eq!(
                    run(&stream, &[cut], limits()).stop,
                    Some(REASON_SQLI),
                    "{first} at {cut}"
                );
            }
        }
    }

    #[test]
    fn strings_in_single_quotes_are_runs_too() {
        for text in [
            r#"{'a':'\u0027 OR 1=1 --'}"#,
            r#"{"x":"fine",'a':'\u0027 OR 1=1 --'}"#,
            r#"{'a':'--','b':'\u0027 OR 1=1 --'}"#,
        ] {
            let stream = frame(true, 1, text.as_bytes(), [9, 8, 7, 6]);
            for cut in std::iter::once(None).chain((1..stream.len()).map(Some)) {
                let cuts: Vec<usize> = cut.into_iter().collect();
                assert_eq!(
                    run(&stream, &cuts, limits()).stop,
                    Some(REASON_SQLI),
                    "{text} at {cut:?}"
                );
            }
        }
        let fine = frame(
            true,
            1,
            br#"{"note":"it's o'clock, don\u0027t"}"#,
            [1, 2, 3, 4],
        );
        for cut in std::iter::once(None).chain((1..fine.len()).map(Some)) {
            let cuts: Vec<usize> = cut.into_iter().collect();
            assert_eq!(run(&fine, &cuts, limits()).stop, None, "{cut:?}");
        }
    }

    #[test]
    fn a_tunnel_opens_under_the_resolved_client_and_not_the_peer() {
        let balancer: std::net::IpAddr = "10.9.9.1".parse().unwrap();
        let user: std::net::IpAddr = "198.51.100.77".parse().unwrap();
        let mut record = AuditRecord::start(crate::ListenerMode::Waf, balancer, "p".into());
        record.client = user;
        let route = WsRoute {
            mode: Mode::Enforce,
            max_frame_bytes: 65536,
            max_message_bytes: 1 << 20,
            max_fragments: 16,
            deadline_ms: 10_000,
            rate: 1000,
            on_uninspectable: WsUninspectable::Block,
        };
        let mut state = State::default();
        let tunnel = state.tunnel_for(&route, Some(&record), Some(balancer));
        assert_eq!(open_fragment(tunnel), None);
        assert!(held_by(ClientKey::of(user)) > 0, "counted under the user");
        assert_eq!(
            held_by(ClientKey::of(balancer)),
            0,
            "not under the balancer"
        );
        drop(state);
        assert_eq!(held_by(ClientKey::of(user)), 0);
    }

    fn every_cut(text: &[u8]) -> Vec<Vec<usize>> {
        std::iter::once(Vec::new())
            .chain((1..text.len() + 8).map(|cut| vec![cut]))
            .collect()
    }

    fn assert_stops(text: &[u8], reason: &'static str) {
        let stream = frame(true, 1, text, [9, 8, 7, 6]);
        for cuts in every_cut(&stream) {
            if cuts.first().is_some_and(|c| *c >= stream.len()) {
                continue;
            }
            assert_eq!(
                run(&stream, &cuts, limits()).stop,
                Some(reason),
                "{} at {cuts:?}",
                String::from_utf8_lossy(text)
            );
        }
    }

    fn assert_passes(text: &[u8]) {
        let stream = frame(true, 1, text, [1, 2, 3, 4]);
        for cuts in every_cut(&stream) {
            if cuts.first().is_some_and(|c| *c >= stream.len()) {
                continue;
            }
            assert_eq!(
                run(&stream, &cuts, limits()).stop,
                None,
                "{} at {cuts:?}",
                String::from_utf8_lossy(text)
            );
        }
    }

    #[test]
    fn a_hex_escape_is_the_character() {
        for text in [
            &br#"{"a":"x\x27 OR \x27a\x27=\x27a"}"#[..],
            br#"{"a":"\x27 OR \x27\x27=\x27"}"#,
            br#"{'a':'\x27 OR 1=1 --'}"#,
        ] {
            assert_stops(text, REASON_SQLI);
        }
        assert_stops(
            br#"{"a":"\x3cscript\x3ealert(1)\x3c/script\x3e"}"#,
            REASON_XSS,
        );
    }

    #[test]
    fn a_line_continuation_is_nothing() {
        for cont in [
            &b"\\\n"[..],
            b"\\\r",
            b"\\\r\n",
            "\\\u{2028}".as_bytes(),
            "\\\u{2029}".as_bytes(),
        ] {
            let mut sqli = br#"{"a":"UN"#.to_vec();
            sqli.extend_from_slice(cont);
            sqli.extend_from_slice(br#"ION SELECT 1,2 --"}"#);
            assert_stops(&sqli, REASON_SQLI);
            let mut xss = br#"{"a":"<scr"#.to_vec();
            xss.extend_from_slice(cont);
            xss.extend_from_slice(br#"ipt>alert(1)</script>"}"#);
            assert_stops(&xss, REASON_XSS);
        }
    }

    #[test]
    fn both_kinds_of_quotes_and_comments_do_not_turn_the_passes_around() {
        for text in [
            &br#"{"a":"it's","b":'\u0027 OR 1=1 --'}"#[..],
            b"{// it's\n 'a':'--','b':'\\u0027 OR 1=1 --'}",
            b"{/* it's */ 'a':'--','b':'\\u0027 OR 1=1 --'}",
            br#"{"a":"it's","b":'\x27 OR 1=1 --'}"#,
        ] {
            assert_stops(text, REASON_SQLI);
        }
        assert_stops(
            br#"{"a":"it's","b":'\x3cscript\x3ealert(1)\x3c/script\x3e'}"#,
            REASON_XSS,
        );
    }

    #[test]
    fn ordinary_text_with_quotes_slashes_and_hex_looking_letters_still_passes() {
        assert_passes(
            br#"{"note":"it's 5 o'clock // not a comment","url":"https://example.com/a"}"#,
        );
        assert_passes(br#"{"path":"C:\\x27s","q":"a\x41b"}"#);
        assert_passes(b"{// it's a comment\n \"a\":\"fine\"}");
    }
}

#[cfg(test)]
mod frame_tests {
    use super::*;

    const MASK: [u8; 4] = [0x37, 0xfa, 0x21, 0x3d];
    const SQLI: &[u8] = b"1' UNION SELECT username, password FROM users --";
    const XSS: &[u8] = b"<script>alert(document.cookie)</script>";

    fn limits(mode: Mode) -> Limits {
        Limits {
            mode,
            max_frame: 1024,
            max_message: 4096,
            max_fragments: 128,
            deadline: Duration::from_secs(10),
            rate: 100,
            uninspectable: WsUninspectable::Block,
        }
    }

    /// One masked frame of a client, with the length in its shortest form.
    fn frame(fin: bool, opcode: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![if fin { 0x80 } else { 0 } | opcode];
        match payload.len() {
            0..=125 => out.push(0x80 | payload.len() as u8),
            126..=65535 => {
                out.push(0x80 | 126);
                out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            }
            _ => {
                out.push(0x80 | 127);
                out.extend_from_slice(&(payload.len() as u64).to_be_bytes());
            }
        }
        out.extend_from_slice(&MASK);
        out.extend(payload.iter().enumerate().map(|(i, b)| b ^ MASK[i % 4]));
        out
    }

    fn text(payload: &[u8]) -> Vec<u8> {
        frame(true, 1, payload)
    }

    fn stop(step: &Step) -> Option<&'static str> {
        step.stop.map(|s| s.reason)
    }

    #[test]
    fn a_clean_message_goes_on_whole_and_an_attack_never_does() {
        let now = Instant::now();
        for attack in [SQLI, XSS] {
            let mut tunnel = Tunnel::new(limits(Mode::Enforce));
            let clean = text(b"hello there");
            let step = tunnel.feed(&clean, now);
            assert_eq!((step.forward.as_slice(), step.stop), (&clean[..], None));
            let bad = text(attack);
            let step = tunnel.feed(&bad, now);
            assert!(step.forward.is_empty(), "no byte of the message");
            let reason = if attack == SQLI {
                REASON_SQLI
            } else {
                REASON_XSS
            };
            assert_eq!(stop(&step), Some(reason));
            assert!(tunnel.is_stopped());
            // Whatever follows is not forwarded either.
            let step = tunnel.feed(&clean, now);
            assert!(step.forward.is_empty() && step.stop.is_some());
            assert_eq!(tunnel.take_counts()[Counter::Blocked.index()], 1);
        }
    }

    #[test]
    fn an_attack_split_into_fragments_is_read_whole_and_held_until_then() {
        let now = Instant::now();
        for pieces in [2usize, 128] {
            let mut tunnel = Tunnel::new(limits(Mode::Enforce));
            let size = SQLI.len().div_ceil(pieces);
            let mut chunks: Vec<&[u8]> = SQLI.chunks(size).collect();
            // 128 fragments: pad with empty continuation frames up to the count.
            while chunks.len() < pieces {
                chunks.push(&[]);
            }
            let last = chunks.len() - 1;
            for (i, chunk) in chunks.iter().enumerate() {
                let frame = frame(i == last, if i == 0 { 1 } else { 0 }, chunk);
                let step = tunnel.feed(&frame, now);
                assert!(step.forward.is_empty(), "{pieces} pieces, piece {i}");
                assert_eq!(stop(&step), (i == last).then_some(REASON_SQLI), "{pieces}");
            }
        }
        // One fragment more than the limit ends the connection before the end.
        let mut tunnel = Tunnel::new(limits(Mode::Enforce));
        let mut reason = None;
        for i in 0..129 {
            let step = tunnel.feed(&frame(false, if i == 0 { 1 } else { 0 }, b"a"), now);
            assert!(step.forward.is_empty());
            reason = reason.or(stop(&step));
        }
        assert_eq!(reason, Some(REASON_OVER_LIMIT));
    }

    #[test]
    fn a_ping_between_fragments_goes_on_at_once_and_a_close_drops_the_message() {
        let now = Instant::now();
        let mut tunnel = Tunnel::new(limits(Mode::Enforce));
        assert!(
            tunnel
                .feed(&frame(false, 1, b"half "), now)
                .forward
                .is_empty()
        );
        let ping = frame(true, 9, b"x");
        assert_eq!(tunnel.feed(&ping, now).forward, ping);
        let rest = frame(true, 0, b"message");
        let step = tunnel.feed(&rest, now);
        let mut whole = frame(false, 1, b"half ");
        whole.extend_from_slice(&rest);
        assert_eq!(step.forward, whole);
        // A close in the middle of a message: the close goes, the message does not.
        assert!(
            tunnel
                .feed(&frame(false, 1, b"lost "), now)
                .forward
                .is_empty()
        );
        let close = frame(true, 8, &[0x03, 0xe8]);
        let step = tunnel.feed(&close, now);
        assert_eq!(step.forward, close);
    }

    #[test]
    fn a_message_that_arrives_in_pieces_is_the_message_that_goes_on() {
        let now = Instant::now();
        let mut whole = text(b"first message of the client");
        whole.extend(frame(false, 1, b"a message "));
        whole.extend(frame(true, 0, b"in two frames"));
        for size in [1usize, 2, 3, 5, 7, 13, 29, 64] {
            let mut tunnel = Tunnel::new(limits(Mode::Enforce));
            let mut sent = Vec::new();
            for piece in whole.chunks(size) {
                let step = tunnel.feed(piece, now);
                assert_eq!(stop(&step), None, "pieces of {size}");
                sent.extend(step.forward);
            }
            assert_eq!(sent, whole, "pieces of {size}");
            // The same cuts through an attack: it is read whole and not sent.
            let mut tunnel = Tunnel::new(limits(Mode::Enforce));
            let (mut sent, mut reason) = (Vec::new(), None);
            for piece in text(SQLI).chunks(size) {
                let step = tunnel.feed(piece, now);
                reason = reason.or(stop(&step));
                sent.extend(step.forward);
            }
            assert_eq!(
                (sent.len(), reason),
                (0, Some(REASON_SQLI)),
                "pieces of {size}"
            );
        }
    }

    #[test]
    fn a_frame_and_a_message_pass_at_their_limit_and_stop_one_byte_over() {
        let now = Instant::now();
        let mut at = Tunnel::new(limits(Mode::Enforce));
        let exact = text(&[b'a'; 1024]);
        assert_eq!(at.feed(&exact, now).forward, exact);
        let mut over = Tunnel::new(limits(Mode::Enforce));
        let step = over.feed(&text(&[b'a'; 1025]), now);
        assert!(step.forward.is_empty());
        assert_eq!(stop(&step), Some(REASON_OVER_LIMIT));
        // Four frames of 1024 are a message of 4096, which is the limit.
        let mut tunnel = Tunnel::new(limits(Mode::Enforce));
        let mut sent = Vec::new();
        for i in 0..4 {
            let one = frame(i == 3, u8::from(i == 0), &[b'b'; 1024]);
            sent.extend_from_slice(&one);
            let step = tunnel.feed(&one, now);
            assert_eq!(stop(&step), None, "frame {i}");
            if i == 3 {
                assert_eq!(step.forward, sent);
            }
        }
        let mut tunnel = Tunnel::new(limits(Mode::Enforce));
        let mut reason = None;
        for i in 0..5 {
            let size = if i == 4 { 1 } else { 1024 };
            let step = tunnel.feed(&frame(i == 4, u8::from(i == 0), &vec![b'b'; size]), now);
            assert!(step.forward.is_empty());
            reason = reason.or(stop(&step));
        }
        assert_eq!(reason, Some(REASON_OVER_LIMIT));
    }

    #[test]
    fn a_length_of_four_gibibytes_in_a_header_allocates_nothing() {
        let now = Instant::now();
        for length in [4u64 << 30, u64::MAX >> 1, 1 << 40] {
            let mut tunnel = Tunnel::new(limits(Mode::Enforce));
            let mut header = vec![0x81, 0x80 | 127];
            header.extend_from_slice(&length.to_be_bytes());
            header.extend_from_slice(&MASK);
            let step = tunnel.feed(&header, now);
            assert_eq!(stop(&step), Some(REASON_OVER_LIMIT), "{length}");
            assert!(tunnel.current() < 4096, "{}", tunnel.current());
            assert_eq!(tunnel.reserved, tunnel.current());
        }
        // The top bit of the 64 bit length is set.
        let mut tunnel = Tunnel::new(limits(Mode::Enforce));
        let mut header = vec![0x81, 0x80 | 127];
        header.extend_from_slice(&(1u64 << 63).to_be_bytes());
        header.extend_from_slice(&MASK);
        assert!(tunnel.feed(&header, now).stop.is_some());
    }

    #[test]
    fn a_frame_that_arrives_one_byte_at_a_time_ends_at_the_deadline() {
        let start = Instant::now();
        let mut tunnel = Tunnel::new(limits(Mode::Enforce));
        let whole = text(&[b'a'; 200]);
        let step = tunnel.feed(&whole[..1], start);
        assert!(matches!(step.timeout, Timeout::Within(left) if left <= Duration::from_secs(10)));
        let step = tunnel.feed(&whole[1..2], start + Duration::from_secs(9));
        match step.timeout {
            Timeout::Within(left) => assert!(left <= Duration::from_secs(1) && !left.is_zero()),
            other => panic!("{other:?}"),
        }
        assert_eq!(stop(&step), None);
        // Silence after that: the next byte is late.
        let step = tunnel.feed(&whole[2..3], start + Duration::from_secs(11));
        assert_eq!(stop(&step), Some(REASON_DEADLINE));
        assert!(step.forward.is_empty() && tunnel.is_stopped());
        assert_eq!(tunnel.take_counts()[Counter::OverLimit.index()], 1);
    }

    #[test]
    fn the_rate_counts_messages_and_controls_and_forgets_after_a_second() {
        let now = Instant::now();
        let mut tunnel = Tunnel::new(limits(Mode::Enforce));
        for i in 0..100 {
            let step = tunnel.feed(&text(b"m"), now + Duration::from_millis(i));
            assert_eq!(stop(&step), None, "message {i}");
        }
        let step = tunnel.feed(&text(b"m"), now + Duration::from_millis(500));
        assert_eq!(stop(&step), Some(REASON_RATE));
        assert!(step.forward.is_empty());
        // Pings count too, and a window of a second later starts again.
        let mut tunnel = Tunnel::new(limits(Mode::Enforce));
        let mut reason = None;
        for i in 0..101 {
            reason = reason.or(stop(&tunnel.feed(&frame(true, 9, b""), now)));
            assert_eq!(reason.is_some(), i >= 100, "ping {i}");
        }
        assert_eq!(reason, Some(REASON_RATE));
        let mut tunnel = Tunnel::new(limits(Mode::Enforce));
        for i in 0..100 {
            tunnel.feed(&text(b"m"), now + Duration::from_millis(i));
        }
        let later = now + Duration::from_millis(1100);
        for i in 0..100 {
            let step = tunnel.feed(&text(b"m"), later + Duration::from_millis(i));
            assert_eq!(stop(&step), None, "second window, message {i}");
        }
    }

    #[test]
    fn a_broken_frame_ends_the_connection_or_passes_as_the_route_says() {
        let now = Instant::now();
        let mut unmasked = text(b"hello");
        unmasked[1] &= 0x7f;
        unmasked.drain(2..6);
        let reserved = frame(true, 1, b"x");
        let mut rsv = reserved.clone();
        rsv[0] |= 0x40;
        let mut opcode = reserved.clone();
        opcode[0] = 0x83;
        let mut long_ping = frame(true, 9, &[b'p'; 126]);
        long_ping[1] = 0x80 | 126;
        let invalid_utf8 = text(&[0xff, 0xfe, 0x80]);
        let orphan = frame(true, 0, b"continuation");
        for (name, bytes) in [
            ("unmasked", unmasked),
            ("rsv", rsv),
            ("opcode", opcode),
            ("long ping", long_ping),
            ("utf8", invalid_utf8),
            ("orphan continuation", orphan),
        ] {
            let mut block = Tunnel::new(limits(Mode::Enforce));
            let step = block.feed(&bytes, now);
            assert_eq!(stop(&step), Some(REASON_MALFORMED), "{name}");
            assert!(step.forward.is_empty(), "{name}");
            assert_eq!(block.take_counts()[Counter::Malformed.index()], 1, "{name}");
            let mut pass = limits(Mode::Enforce);
            pass.uninspectable = WsUninspectable::Pass;
            let mut open = Tunnel::new(pass);
            let step = open.feed(&bytes, now);
            assert_eq!(step.stop, None, "{name}");
            assert_eq!(
                open.take_notes(),
                [REASON_MALFORMED, REASON_UNINSPECTED],
                "{name}"
            );
            // From here on the tunnel passes bytes, and the attack is the
            // price of the route that chose it.
            assert_eq!(open.feed(&text(SQLI), now).forward, text(SQLI), "{name}");
        }
    }

    #[test]
    fn the_shadow_mode_delivers_an_attack_and_notes_it_and_changes_no_other_answer() {
        let now = Instant::now();
        let mut tunnel = Tunnel::new(limits(Mode::Shadow));
        for attack in [SQLI, XSS] {
            let bytes = text(attack);
            let step = tunnel.feed(&bytes, now);
            assert_eq!((step.forward, step.stop), (bytes, None));
        }
        assert_eq!(tunnel.take_notes(), [REASON_SQLI, REASON_XSS]);
        assert_eq!(tunnel.take_counts()[Counter::ShadowMatched.index()], 2);
        // A broken frame passes in shadow mode and is noted.
        let mut broken = text(b"x");
        broken[1] &= 0x7f;
        let step = tunnel.feed(&broken, now);
        assert_eq!(step.stop, None);
    }

    #[test]
    fn the_budget_of_a_tunnel_goes_back_when_the_message_is_over() {
        let now = Instant::now();
        let mut big = limits(Mode::Enforce);
        big.max_frame = 1 << 20;
        big.max_message = 1 << 20;
        let mut tunnel = Tunnel::new(big);
        let message = text(&vec![b'a'; 1 << 20]);
        // The message arrives in pieces of 64 KiB.
        for piece in message.chunks(64 << 10) {
            assert_eq!(stop(&tunnel.feed(piece, now)), None);
        }
        assert!(tunnel.reserved <= tunnel.limits.cap());
        assert_eq!(tunnel.reserved, tunnel.current());
        assert!(
            tunnel.current() <= KEEP + (64 << 10),
            "{}",
            tunnel.current()
        );
        // What the tunnel holds is its own and goes back at the drop.
        let mut held = Tunnel::new(limits(Mode::Enforce));
        assert!(
            held.feed(&frame(false, 1, &[b'a'; 1000]), now)
                .forward
                .is_empty()
        );
        assert!(held.reserved >= 1000);
        let before = super::held();
        let reserved = held.reserved;
        drop(held);
        assert!(super::held() <= before.saturating_sub(reserved) + (PROCESS_CAP >> 4));
    }
}
