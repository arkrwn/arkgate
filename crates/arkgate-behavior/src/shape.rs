//! Shapes: what a client looks like below HTTP, beside what it
//! says that it is.
//!
//! A `User-Agent` is a line of text, and anybody writes the one of a
//! browser. The order of the ciphers that a program offers when it opens a
//! TLS connection, and the settings with which it opens HTTP/2, come from
//! the libraries that the program is built on. The proxy keeps each as a
//! number, the *shape*, and this module has the three things that are said
//! of a shape without a list of known ones:
//!
//! - [`engine`] reads which browser engine a `User-Agent` names, and
//!   [`Program`] the name under which a client comes at all.
//! - [`Company`] learns, for each engine, which shapes the clients that
//!   name it come with. Thousands of people with one browser have one
//!   shape. A program that only says that it is that browser comes with
//!   the shape of its own library, which few or no other clients of that
//!   name have: it is *rare*.
//! - [`Sessions`] follows a session. A session lives in one program, so a
//!   session that comes with another shape, or under the name of another
//!   program, was carried from where it began to somewhere else.
//!
//! **Nothing here knows a browser.** No shape is built in. What is usual
//! is what most clients of a name do at this proxy, so a new version of a
//! browser is usual as soon as enough people have it, and until
//! [`Test::many`] clients share one shape nothing is called rare.
//!
//! **Memory.** A [`Company`] is [`ROWS`] rows of [`PLACES`] shapes, and a
//! [`Sessions`] table is [`CELLS`] slots of [`SLOT_BYTES`] bytes. Both are
//! allocated once and never grow, whatever the clients send.
//!
//! The crate stays pure: no I/O, no thread and no clock. The caller passes
//! the tick, and the keys that it passes are keyed hashes.

use std::{num::NonZeroU32, sync::Mutex};

use crate::{DistinctSet, Estimate, Tick, distinct::LIMIT};

/// The longest `User-Agent` that is read. A longer one names no engine.
pub const MAX_AGENT: usize = 512;
/// The most bytes of the name of a program.
pub const MAX_PROGRAM: usize = 32;

/// A browser engine, as a `User-Agent` names it. The engine decides the
/// libraries below HTTP, and the brand on top of it does not: every
/// browser on Chromium has the shapes of Chromium.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Engine {
    Chromium,
    Gecko,
    WebKit,
}

impl Engine {
    pub const ALL: [Self; 3] = [Self::Chromium, Self::Gecko, Self::WebKit];

    pub const fn name(self) -> &'static str {
        match self {
            Self::Chromium => "chromium",
            Self::Gecko => "gecko",
            Self::WebKit => "webkit",
        }
    }
}

fn has(text: &[u8], part: &[u8]) -> bool {
    text.windows(part.len()).any(|window| window == part)
}

/// The engine that a `User-Agent` names, if it names a browser.
///
/// A crawler that says what it is, with `compatible;` or with the address
/// of a page about itself, names no browser, whatever else its line has.
/// A browser on iOS is WebKit under any brand, and its line says so: it
/// has no `Chrome/` and no `Firefox/`.
pub fn engine(agent: &[u8]) -> Option<Engine> {
    if agent.len() > MAX_AGENT || !agent.starts_with(b"Mozilla/5.0 ") {
        return None;
    }
    if has(agent, b"compatible;") || has(agent, b"+http") {
        return None;
    }
    if has(agent, b"Gecko/") && has(agent, b"Firefox/") {
        return Some(Engine::Gecko);
    }
    if !has(agent, b"AppleWebKit/") {
        return None;
    }
    if has(agent, b"Chrome/") || has(agent, b"Chromium/") {
        return Some(Engine::Chromium);
    }
    (has(agent, b"Safari/") || has(agent, b"Mobile/")).then_some(Engine::WebKit)
}

/// The name under which a client comes: its engine when it names a
/// browser, so that a browser stays the same program when it gets a new
/// version, else the first word of its `User-Agent` in small letters, as
/// `curl` of `curl/8.5.0`. A client without a `User-Agent` has the empty
/// name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Program {
    bytes: [u8; MAX_PROGRAM],
    len: u8,
}

impl Program {
    pub fn of(agent: &[u8]) -> Self {
        let mut bytes = [0; MAX_PROGRAM];
        let mut len = 0;
        let mut put = |byte: u8| {
            if let Some(slot) = bytes.get_mut(len) {
                *slot = byte;
                len += 1;
            }
        };
        match engine(agent) {
            Some(engine) => engine.name().bytes().for_each(&mut put),
            None => {
                let ends = |byte: &u8| b"/ (;,".contains(byte) || !byte.is_ascii_graphic();
                let start = agent.iter().position(|byte| *byte != b' ').unwrap_or(0);
                let word = agent.get(start..).unwrap_or(&[]);
                let word = word.iter().take_while(|byte| !ends(byte));
                word.for_each(|byte| put(byte.to_ascii_lowercase()));
            }
        }
        Self {
            bytes,
            len: len as u8,
        }
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }

    /// 32 bits of the name, never zero. Two names that share them are
    /// taken for one program, which hides a change and makes none up.
    pub fn tag(&self) -> u32 {
        // FNV-1a. The tag is only compared inside the slot of one session.
        let mut hash: u32 = 0x811c_9dc5;
        for byte in self.as_bytes() {
            hash = (hash ^ u32::from(*byte)).wrapping_mul(0x0100_0193);
        }
        hash.max(1)
    }
}

/// Which of the two shapes of a connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Tls,
    H2,
}

/// The rows of a [`Company`]: one for each engine and kind.
pub const ROWS: usize = Engine::ALL.len() * 2;
/// The shapes that one row tells apart.
pub const PLACES: usize = 32;

/// When a shape is rare for the engine that its client names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Test {
    many: u16,
    share: u16,
    span: NonZeroU32,
}

impl Test {
    /// The usual shape has at least `many` clients, and a rare one fewer
    /// than `share` percent of them. A client counts for one to two times
    /// `span` ticks.
    pub fn new(many: u16, share: u8, span: Tick) -> Self {
        Self {
            many: many.max(1),
            share: u16::from(share.clamp(1, 100)),
            span: NonZeroU32::new(span).unwrap_or(NonZeroU32::MIN),
        }
    }
}

/// How a shape stands among the shapes of the clients that name its
/// engine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Standing {
    /// Not enough clients of one shape to say what is usual.
    Unknown,
    /// The usual shape, or one with enough clients beside it.
    Usual,
    /// Few clients have it, while many have another one.
    Rare {
        /// The clients with this shape, about.
        clients: u16,
        /// The clients with the usual one, about, and 251 for more than
        /// can be counted.
        usual: u16,
    },
}

#[derive(Clone, Copy)]
struct Place {
    /// Zero is an empty place.
    shape: u64,
    clients: DistinctSet,
}

impl Place {
    const EMPTY: Self = Self {
        shape: 0,
        clients: DistinctSet::new(),
    };
}

fn count(place: &Place, now: Tick, span: NonZeroU32) -> u16 {
    match place.clients.estimate(now, span) {
        Estimate::Count(count) => count,
        Estimate::Saturated => LIMIT + 1,
    }
}

fn mix(key: u64) -> u64 {
    key.wrapping_mul(0x9e37_79b9_7f4a_7c15)
}

/// Which shapes the clients of each engine come with.
pub struct Company {
    rows: [Mutex<[Place; PLACES]>; ROWS],
}

impl Default for Company {
    fn default() -> Self {
        Self::new()
    }
}

impl Company {
    pub fn new() -> Self {
        Self {
            rows: std::array::from_fn(|_| Mutex::new([Place::EMPTY; PLACES])),
        }
    }

    /// Counts the client `client` for the shape `shape` among those that
    /// name `engine`, and says how the shape stands. `client` is a keyed
    /// hash, so nobody can aim at a bit of the count.
    ///
    /// A new shape takes an empty place of the row, else the place whose
    /// shape has the fewest clients. So a client that comes with a
    /// thousand shapes pushes out its own last one, and the usual shape
    /// is the last to go. [`Standing::Unknown`] for a shape of zero and
    /// when the lock is poisoned.
    pub fn see(
        &self,
        engine: Engine,
        kind: Kind,
        shape: u64,
        client: u64,
        now: Tick,
        test: &Test,
    ) -> Standing {
        let row = engine as usize * 2 + kind as usize;
        let Some(Ok(mut row)) = self.rows.get(row).map(Mutex::lock) else {
            return Standing::Unknown;
        };
        if shape == 0 {
            return Standing::Unknown;
        }
        let at = match row.iter().position(|place| place.shape == shape) {
            Some(at) => at,
            None => {
                let fewest = |(_, place): &(usize, &Place)| {
                    let empty = place.shape == 0;
                    (!empty, count(place, now, test.span))
                };
                let at = row.iter().enumerate().min_by_key(fewest);
                let at = at.map_or(0, |(at, _)| at);
                row[at] = Place {
                    shape,
                    clients: DistinctSet::new(),
                };
                at
            }
        };
        let bit = (mix(client) >> 57) as u8;
        row[at].clients.insert_bit(now, test.span, bit);
        let mine = count(&row[at], now, test.span);
        let usual = row.iter().filter(|place| place.shape != 0);
        let usual = usual.map(|place| count(place, now, test.span)).max();
        let usual = usual.unwrap_or(0);
        if usual < test.many {
            return Standing::Unknown;
        }
        if u32::from(mine) * 100 < u32::from(usual) * u32::from(test.share) {
            Standing::Rare {
                clients: mine,
                usual,
            }
        } else {
            Standing::Usual
        }
    }

    /// The shapes that the rows hold at `now`, with at least one client.
    pub fn held(&self, now: Tick, test: &Test) -> usize {
        let live = |place: &&Place| place.shape != 0 && count(place, now, test.span) > 0;
        let rows = self.rows.iter().filter_map(|row| row.lock().ok());
        rows.map(|row| row.iter().filter(live).count()).sum()
    }
}

/// The slots of a [`Sessions`] table.
pub const CELLS: usize = 16_384;
/// The bytes of one slot.
pub const SLOT_BYTES: usize = 32;
const SHARDS: usize = 64;
const WAYS: usize = 4;
const BUCKETS: usize = CELLS / (SHARDS * WAYS);

const _: () = assert!(size_of::<Slot>() == SLOT_BYTES);
const _: () = assert!(BUCKETS.is_power_of_two());

/// How a session differs from what it began as.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Change {
    /// The same program, with another shape.
    Moved,
    /// Another program.
    Carried,
}

impl Change {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Moved => "moved",
            Self::Carried => "carried",
        }
    }
}

/// What a request is for its session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Seen {
    /// The first request of the session that the table knows.
    First,
    /// As the session began.
    Own,
    /// It differs from how the session began, and so did the request
    /// before it that differed.
    Again(Change),
    /// It differs from how the session began, in a way that is new.
    New(Change),
}

/// The counters of a table. No field names a session.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    /// The slots in use.
    pub used: usize,
    /// The slots that a newer session pushed out.
    pub evicted: u64,
}

/// One session: how it began and the last way in which it differed.
#[derive(Clone, Copy, Debug)]
struct Slot {
    /// Zero is an empty slot.
    key: u64,
    /// The tag of the program that the session began in.
    program: u32,
    /// The tag of the shape that it began with, zero while no request of
    /// it had a shape.
    shape: u32,
    /// The program and the shape of the last request that differed. A
    /// program of zero is none.
    other_program: u32,
    other_shape: u32,
    /// When the session was last seen.
    seen: Tick,
    _spare: u32,
}

impl Slot {
    const EMPTY: Self = Self {
        key: 0,
        program: 0,
        shape: 0,
        other_program: 0,
        other_shape: 0,
        seen: 0,
        _spare: 0,
    };
}

/// Whether a request under `program` with `shape` is the look that is
/// known as `known`. A shape of zero is not known, on either side, and
/// says nothing: a session that came without TLS once has not changed.
fn fits(known: (u32, u32), program: u32, shape: u32) -> bool {
    known.0 == program && (shape == 0 || known.1 == 0 || known.1 == shape)
}

struct Shard {
    buckets: Box<[[Slot; WAYS]]>,
    stats: Stats,
}

/// The sessions of one process.
pub struct Sessions {
    shards: Box<[Mutex<Shard>]>,
}

impl Default for Sessions {
    fn default() -> Self {
        Self::new()
    }
}

/// 32 bits of a shape for a slot, never zero for a shape that is one.
pub fn shape_tag(shape: u64) -> u32 {
    if shape == 0 {
        return 0;
    }
    ((shape >> 32) as u32).max(1)
}

impl Sessions {
    /// An empty table. Everything that it will ever hold is allocated
    /// here.
    pub fn new() -> Self {
        let shard = || {
            Mutex::new(Shard {
                buckets: vec![[Slot::EMPTY; WAYS]; BUCKETS].into_boxed_slice(),
                stats: Stats::default(),
            })
        };
        Self {
            shards: (0..SHARDS).map(|_| shard()).collect(),
        }
    }

    /// The counters, summed over the shards. A shard whose lock is
    /// poisoned counts as empty.
    pub fn stats(&self) -> Stats {
        let mut all = Stats::default();
        for shard in self.shards.iter() {
            if let Ok(shard) = shard.lock() {
                all.used += shard.stats.used;
                all.evicted += shard.stats.evicted;
            }
        }
        all
    }

    /// Notes a request of the session `session` that came under the
    /// program `program` with the shape `shape`, both as tags, and says
    /// what it is for the session. A session that was not seen for `keep`
    /// ticks begins anew. `None` for a session or a program of zero and
    /// when the lock of the shard is poisoned.
    ///
    /// A new session takes an empty slot of its bucket, else one that was
    /// not seen for `keep`, else the one that was seen least lately.
    pub fn see(
        &self,
        session: u64,
        program: u32,
        shape: u32,
        now: Tick,
        keep: Tick,
    ) -> Option<Seen> {
        if session == 0 || program == 0 {
            return None;
        }
        let h = mix(session);
        let shard = self.shards.get((h >> 58) as usize)?;
        let mut shard = shard.lock().ok()?;
        let shard = &mut *shard;
        let bucket = shard
            .buckets
            .get_mut(((h >> 20) as usize) & (BUCKETS - 1))?;
        let idle = |slot: &Slot| now.saturating_sub(slot.seen) > keep;
        let begin = Slot {
            key: session,
            program,
            shape,
            seen: now,
            ..Slot::EMPTY
        };
        let Some(at) = bucket.iter().position(|slot| slot.key == session) else {
            let empty = bucket.iter().position(|slot| slot.key == 0);
            let at = empty.or_else(|| bucket.iter().position(idle));
            let least = || bucket.iter().enumerate().min_by_key(|(_, slot)| slot.seen);
            let at = at.or_else(|| least().map(|(at, _)| at)).unwrap_or(0);
            if bucket[at].key == 0 {
                shard.stats.used += 1;
            } else {
                shard.stats.evicted += 1;
            }
            bucket[at] = begin;
            return Some(Seen::First);
        };
        let slot = &mut bucket[at];
        if idle(slot) {
            *slot = begin;
            return Some(Seen::First);
        }
        slot.seen = slot.seen.max(now);
        if fits((slot.program, slot.shape), program, shape) {
            if slot.shape == 0 {
                slot.shape = shape;
            }
            return Some(Seen::Own);
        }
        let change = if slot.program == program {
            Change::Moved
        } else {
            Change::Carried
        };
        if fits((slot.other_program, slot.other_shape), program, shape) {
            if slot.other_shape == 0 {
                slot.other_shape = shape;
            }
            return Some(Seen::Again(change));
        }
        (slot.other_program, slot.other_shape) = (program, shape);
        Some(Seen::New(change))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHROME: &[u8] = b"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
    const FIREFOX: &[u8] =
        b"Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0";
    const SAFARI: &[u8] = b"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15";

    #[test]
    fn a_user_agent_names_the_engine_of_its_browser() {
        let cases: [(&[u8], Option<Engine>); 14] = [
            (CHROME, Some(Engine::Chromium)),
            (FIREFOX, Some(Engine::Gecko)),
            (SAFARI, Some(Engine::WebKit)),
            // Another brand on Chromium.
            (
                b"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0",
                Some(Engine::Chromium),
            ),
            // On iOS every brand is WebKit, and none says `Chrome/`.
            (
                b"Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/131.0.6778.73 Mobile/15E148 Safari/604.1",
                Some(Engine::WebKit),
            ),
            (
                b"Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) FxiOS/133.0 Mobile/15E148 Safari/605.1.15",
                Some(Engine::WebKit),
            ),
            // A page inside an application on iOS.
            (
                b"Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148",
                Some(Engine::WebKit),
            ),
            (
                b"Mozilla/5.0 (Android 14; Mobile; rv:133.0) Gecko/133.0 Firefox/133.0",
                Some(Engine::Gecko),
            ),
            // A crawler that says what it is names no browser.
            (
                b"Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ExampleBot/2.1; +http://bot.example/about) Chrome/131.0.0.0 Safari/537.36",
                None,
            ),
            (
                b"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_5) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/13.1 Safari/605.1.15 (ExampleBot/0.1; +http://bot.example/)",
                None,
            ),
            (b"Mozilla/5.0 (compatible; MSIE 10.0; Windows NT 6.2)", None),
            (b"curl/8.5.0", None),
            (b"Mozilla/5.0 (X11; Linux x86_64)", None),
            (b"", None),
        ];
        for (agent, engine_of) in cases {
            let text = String::from_utf8_lossy(agent);
            assert_eq!(engine(agent), engine_of, "{text}");
        }
        // The words of a browser somewhere in a line that does not begin
        // as one, and a line that is too long to be one.
        assert_eq!(engine(&[&b"x "[..], CHROME].concat()), None);
        let long = [CHROME, &[b' '; MAX_AGENT][..]].concat();
        assert_eq!(engine(&long), None);
    }

    #[test]
    fn a_program_has_the_name_of_its_engine_or_its_first_word() {
        let name = |agent: &[u8]| String::from_utf8(Program::of(agent).as_bytes().to_vec());
        assert_eq!(name(CHROME).unwrap(), "chromium");
        assert_eq!(name(FIREFOX).unwrap(), "gecko");
        assert_eq!(name(SAFARI).unwrap(), "webkit");
        assert_eq!(name(b"curl/8.5.0").unwrap(), "curl");
        assert_eq!(name(b"python-requests/2.32.3").unwrap(), "python-requests");
        assert_eq!(name(b"Go-http-client/2.0").unwrap(), "go-http-client");
        assert_eq!(name(b"  okhttp/4.12.0").unwrap(), "okhttp");
        assert_eq!(name(b"Wget (linux)").unwrap(), "wget");
        assert_eq!(name(b"").unwrap(), "");
        assert_eq!(name(b"/").unwrap(), "");
        // A version of a browser is no other program.
        let newer = CHROME.to_vec();
        let newer = String::from_utf8(newer).unwrap().replace("131", "132");
        assert_eq!(Program::of(newer.as_bytes()), Program::of(CHROME));
        // A long word is cut, and bytes that are no text end it.
        let long = [b'a'; 80];
        assert_eq!(Program::of(&long).as_bytes().len(), MAX_PROGRAM);
        assert_eq!(name(b"tool\x00more").unwrap(), "tool");
        assert_eq!(name(b"t\xffool").unwrap(), "t");
        // The tags differ, and none is zero.
        let tags: [&[u8]; 6] = [CHROME, FIREFOX, SAFARI, b"curl/8", b"wget/1", b""];
        let tags = tags.map(|agent| Program::of(agent).tag());
        for (at, tag) in tags.iter().enumerate() {
            assert_ne!(*tag, 0);
            assert!(!tags[..at].contains(tag));
        }
    }

    /// Fifty clients, five percent, a span of 1000 ticks.
    fn test() -> Test {
        Test::new(50, 5, 1_000)
    }

    /// Client keys that are spread as keyed hashes are.
    fn client(n: u64) -> u64 {
        (n + 1).wrapping_mul(0xd6e8_feb8_6659_fd93).rotate_left(29) ^ 0x5851_f42d_4c95_7f2d
    }

    fn crowd(company: &Company, engine: Engine, shape: u64, clients: std::ops::Range<u64>) {
        for n in clients {
            company.see(engine, Kind::Tls, shape, client(n), 10, &test());
        }
    }

    #[test]
    fn nothing_is_rare_until_many_clients_have_one_shape() {
        let company = Company::new();
        let see =
            |shape, n| company.see(Engine::Chromium, Kind::Tls, shape, client(n), 10, &test());
        // A few people with a browser, and one program that says that it
        // is that browser.
        for n in 0..20 {
            assert_eq!(see(0xaaaa, n), Standing::Unknown);
        }
        assert_eq!(see(0xbbbb, 900), Standing::Unknown);
        // A shape of zero is none.
        assert_eq!(see(0, 901), Standing::Unknown);
        assert_eq!(company.held(10, &test()), 2);
    }

    #[test]
    fn a_shape_that_few_clients_have_beside_a_usual_one_is_rare() {
        let company = Company::new();
        crowd(&company, Engine::Chromium, 0xaaaa, 0..200);
        let see = |engine, shape, n| company.see(engine, Kind::Tls, shape, client(n), 10, &test());
        assert_eq!(see(Engine::Chromium, 0xaaaa, 3), Standing::Usual);
        let Standing::Rare { clients, usual } = see(Engine::Chromium, 0xbbbb, 900) else {
            panic!("one client beside two hundred is rare");
        };
        assert_eq!(clients, 1);
        assert!(usual >= 150, "{usual}");
        // The same client again is still one client.
        assert!(matches!(
            see(Engine::Chromium, 0xbbbb, 900),
            Standing::Rare { clients: 1, .. }
        ));
        // Another engine has a company of its own, and so has the other
        // kind of shape.
        assert_eq!(see(Engine::Gecko, 0xbbbb, 900), Standing::Unknown);
        let h2 = company.see(Engine::Chromium, Kind::H2, 0xbbbb, client(900), 10, &test());
        assert_eq!(h2, Standing::Unknown);
    }

    #[test]
    fn a_second_shape_with_enough_clients_is_usual_too() {
        let company = Company::new();
        crowd(&company, Engine::WebKit, 0xaaaa, 0..120);
        // Five percent of about 120 is six: seven clients are enough, and
        // the count of a small crowd is exact or one above.
        let see = |n| company.see(Engine::WebKit, Kind::Tls, 0xcccc, client(n), 10, &test());
        let standings: Vec<_> = (500..520).map(see).collect();
        assert!(matches!(standings[0], Standing::Rare { .. }));
        assert_eq!(standings[19], Standing::Usual);
        let first_usual = standings.iter().position(|s| *s == Standing::Usual);
        assert!((4..=9).contains(&first_usual.unwrap()), "{first_usual:?}");
    }

    #[test]
    fn the_clients_of_a_shape_are_forgotten_after_two_spans() {
        let company = Company::new();
        crowd(&company, Engine::Gecko, 0xaaaa, 0..200);
        let see =
            |shape, n, now| company.see(Engine::Gecko, Kind::Tls, shape, client(n), now, &test());
        assert!(matches!(see(0xbbbb, 900, 10), Standing::Rare { .. }));
        // In the next span the crowd still counts.
        assert!(matches!(see(0xbbbb, 900, 1_500), Standing::Rare { .. }));
        // Two spans on nobody was seen with the usual shape.
        assert_eq!(see(0xbbbb, 900, 3_500), Standing::Unknown);
        assert_eq!(company.held(3_500, &test()), 1);
    }

    #[test]
    fn a_full_row_gives_the_place_of_the_shape_with_the_fewest_clients() {
        let company = Company::new();
        crowd(&company, Engine::Chromium, 0xaaaa, 0..200);
        crowd(&company, Engine::Chromium, 0xbbbb, 300..320);
        // One client with far more shapes than a row has places.
        for shape in 1..=500u64 {
            company.see(
                Engine::Chromium,
                Kind::Tls,
                0x1_0000 + shape,
                client(900),
                10,
                &test(),
            );
        }
        assert_eq!(company.held(10, &test()), PLACES);
        // The two shapes with clients are still there with their counts.
        let see =
            |shape, n| company.see(Engine::Chromium, Kind::Tls, shape, client(n), 10, &test());
        assert_eq!(see(0xaaaa, 1), Standing::Usual);
        assert_eq!(see(0xbbbb, 301), Standing::Usual);
    }

    const KEEP: Tick = 36_000;

    #[test]
    fn a_session_that_stays_where_it_began_is_its_own() {
        let sessions = Sessions::new();
        let (browser, shape) = (Program::of(CHROME).tag(), shape_tag(0xaaaa_0000_0000_0001));
        assert_eq!(sessions.see(7, browser, shape, 10, KEEP), Some(Seen::First));
        for now in [11, 500, 30_000] {
            assert_eq!(sessions.see(7, browser, shape, now, KEEP), Some(Seen::Own));
        }
        assert_eq!(sessions.stats().used, 1);
        // No session and no program.
        assert_eq!(sessions.see(0, browser, shape, 10, KEEP), None);
        assert_eq!(sessions.see(7, 0, shape, 10, KEEP), None);
    }

    #[test]
    fn a_session_that_comes_from_another_program_was_carried() {
        let sessions = Sessions::new();
        let (browser, script) = (
            Program::of(CHROME).tag(),
            Program::of(b"python-requests/2.32").tag(),
        );
        let (one, two) = (
            shape_tag(0xaaaa_0000_0000_0001),
            shape_tag(0xbbbb_0000_0000_0002),
        );
        let see = |program, shape, now| sessions.see(7, program, shape, now, KEEP);
        assert_eq!(see(browser, one, 10), Some(Seen::First));
        // The cookie is in a script now, which says what it is.
        assert_eq!(see(script, two, 20), Some(Seen::New(Change::Carried)));
        assert_eq!(see(script, two, 21), Some(Seen::Again(Change::Carried)));
        // The person goes on in the browser.
        assert_eq!(see(browser, one, 22), Some(Seen::Own));
        assert_eq!(see(script, two, 23), Some(Seen::Again(Change::Carried)));
        // The script now writes the name of the browser, and has the
        // shape of its own library still.
        assert_eq!(see(browser, two, 30), Some(Seen::New(Change::Moved)));
        assert_eq!(see(browser, two, 31), Some(Seen::Again(Change::Moved)));
        // And the first way to differ is new again after another one.
        assert_eq!(see(script, two, 32), Some(Seen::New(Change::Carried)));
    }

    #[test]
    fn a_request_without_a_shape_changes_nothing() {
        let sessions = Sessions::new();
        let (browser, script) = (Program::of(FIREFOX).tag(), Program::of(b"curl/8.5.0").tag());
        let shape = shape_tag(0xaaaa_0000_0000_0001);
        let see = |program, shape, now| sessions.see(9, program, shape, now, KEEP);
        // It began without TLS, as before a redirect.
        assert_eq!(see(browser, 0, 10), Some(Seen::First));
        assert_eq!(see(browser, shape, 11), Some(Seen::Own));
        assert_eq!(see(browser, 0, 12), Some(Seen::Own));
        // From then on the shape is known.
        let other = shape_tag(0xcccc_0000_0000_0003);
        assert_eq!(see(browser, other, 13), Some(Seen::New(Change::Moved)));
        // Another program is another program without a shape too, and its
        // shape is learned when it shows one.
        assert_eq!(see(script, 0, 14), Some(Seen::New(Change::Carried)));
        assert_eq!(see(script, other, 15), Some(Seen::Again(Change::Carried)));
        assert_eq!(see(script, shape, 16), Some(Seen::New(Change::Carried)));
    }

    #[test]
    fn a_session_that_was_away_for_long_begins_anew() {
        let sessions = Sessions::new();
        let (browser, script) = (Program::of(SAFARI).tag(), Program::of(b"node").tag());
        let shape = shape_tag(0xaaaa_0000_0000_0001);
        assert_eq!(sessions.see(5, browser, shape, 10, KEEP), Some(Seen::First));
        assert_eq!(
            sessions.see(5, script, shape, 10 + KEEP, KEEP),
            Some(Seen::New(Change::Carried))
        );
        let later = 10 + 2 * KEEP + 1;
        assert_eq!(
            sessions.see(5, script, shape, later, KEEP),
            Some(Seen::First)
        );
        assert_eq!(
            sessions.see(5, script, shape, later + 1, KEEP),
            Some(Seen::Own)
        );
        assert_eq!(
            sessions.stats(),
            Stats {
                used: 1,
                evicted: 0
            }
        );
    }

    #[test]
    fn a_full_table_forgets_the_session_that_was_seen_least_lately() {
        let sessions = Sessions::new();
        let (browser, shape) = (Program::of(CHROME).tag(), shape_tag(0xaaaa_0000_0000_0001));
        // Far more sessions than slots, each seen once, one tick apart.
        let count = CELLS as u64 * 3;
        for session in 1..=count {
            let now = session as Tick;
            assert_eq!(
                sessions.see(session, browser, shape, now, KEEP),
                Some(Seen::First)
            );
        }
        let stats = sessions.stats();
        assert!(stats.used <= CELLS);
        assert_eq!(stats.used as u64 + stats.evicted, count);
        // The last one is still known, and a forgotten one begins anew
        // without being called changed.
        let now = count as Tick;
        assert_eq!(
            sessions.see(count, browser, shape, now, KEEP),
            Some(Seen::Own)
        );
        let script = Program::of(b"curl/8").tag();
        assert_eq!(sessions.see(1, script, shape, now, KEEP), Some(Seen::First));
    }

    #[test]
    fn a_shape_has_a_tag_that_is_zero_only_for_none() {
        assert_eq!(shape_tag(0), 0);
        assert_eq!(shape_tag(1), 1);
        assert_eq!(shape_tag(0xffff_ffff), 1);
        assert_eq!(shape_tag(0x1234_5678_0000_0000), 0x1234_5678);
    }
}
