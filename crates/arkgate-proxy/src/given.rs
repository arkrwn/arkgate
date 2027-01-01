//! Given objects, in the proxy. Experimental.
//!
//! An application says whose an object is by listing it. The proxy reads
//! the answers of the routes that the policy names with `gives`, notes
//! which client was given which object, and says of a request on a route
//! with a `kind` whether its client asks for an object that an answer gave
//! to somebody else. It counts and records, and it changes no answer: what
//! it found reaches an answer only through combined scoring.
//!
//! **Who a client is.** The subject of a token that the route verified,
//! then the value of the cookie or the header that the `holder` node
//! names, then the address, an IPv6 one as its `/64`. An answer gives its
//! objects to the first of these that the request has. A request holds
//! what any of them was given, so a client that signs in keeps what it
//! was listed before. A session that an application starts anew is
//! another value: an address is noted with the sessions that were given
//! objects at it, and holds what they hold, so a client that comes back
//! with a new session keeps what the old one was listed. Each is a keyed
//! hash, and no value is kept.
//!
//! **Where it runs.** [`Tap::push`] copies what the client gets of an
//! answer, behind every rule and transformation of the route and up to
//! `max-bytes`: one copy and nothing else before the last byte is with the
//! client. [`Keeper::observe`] runs in `logging`, after the answer, and
//! does the rest: one pass over the copy, one SHA-256 for each ID, of
//! which an answer gives at most 1024, and one lock of one shard for each.
//!
//! **What is read.** A final answer of the upstream of the route with a
//! status of 200 to 299 other than 204, 205 and 206, a JSON content type
//! and no content encoding, so the upstream of such a route is asked for
//! none. An answer that ends and is no JSON document gives nothing. One
//! that is longer than `max-bytes` gives what stands before the cut,
//! without a number that the cut may have made shorter, and is no list
//! that its client has seen the whole of.
//!
//! **Failure.** Nothing here can fail a request. A lock that a panic
//! poisoned is left alone and counted in `arkgate_behavior_errors_total`.

use crate::metrics::Metrics;
use arc_swap::ArcSwapOption;
use arkgate_behavior::{
    HashKey, Hashed, Tick,
    given::{Asked, Gave, Pair, Table},
    signal::{TAG_GIVEN, TAG_HOLDER, TAG_LINKED, TAG_LISTED},
};
use arkgate_engine::{
    CompiledPolicy,
    given::{Given, GivenRoute, Gives, Holder, Step},
};
use serde::{
    Serialize,
    de::{DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor},
};
use std::{
    net::IpAddr,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

/// What the proxy made of a request for an object that its client was not
/// given, in the field `given` of the audit record. The kind is a name of
/// the policy. No ID, no client and no hash of either is here.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct GivenRecord {
    /// `foreign`: an answer gave the object to another client and none to
    /// this one. `ungiven`: no answer gave it to anybody, and this client
    /// was listed the objects of the kind.
    pub verdict: &'static str,
    /// The kind of the object.
    pub kind: String,
    /// Whether the upstream of the route answered the request with a
    /// status below 400: the application let the client have it.
    pub answered: bool,
    /// Whether this client asked for this object before, within the time
    /// that the table keeps. Such a request is recorded and feeds no
    /// score a second time.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub again: bool,
}

impl GivenRecord {
    /// The verdict of the record `foreign`.
    pub const FOREIGN: &'static str = "foreign";
    /// The verdict of the record `ungiven`.
    pub const UNGIVEN: &'static str = "ungiven";

    /// Whether the request is an input of combined scoring under `verdict`.
    pub fn counts_as(&self, verdict: &str) -> bool {
        self.verdict == verdict && !self.again
    }
}

/// The keyed hash of an object of a kind. The name of the kind is hashed
/// with the ID, so the table outlives a policy that adds or removes a
/// kind, and the same ID of two kinds is two objects.
pub fn object(key: &HashKey, kind: &str, id: &[u8]) -> Hashed {
    key.hash(TAG_GIVEN, &[kind.as_bytes(), id])
}

/// The pair that says that `holder` was listed the objects of `kind`.
fn listed(key: &HashKey, kind: &str, holder: &Hashed) -> Pair {
    let note = key.hash(TAG_LISTED, &[kind.as_bytes(), holder.as_bytes()]);
    Pair::new(&note, holder)
}

/// The pair that says that `address` had the session `holder`, which is
/// the part of a pair that the table has of it, when an answer gave that
/// session objects.
fn linked(key: &HashKey, address: &Hashed, holder: u32) -> Pair {
    let note = key.hash(TAG_LINKED, &[address.as_bytes(), &holder.to_le_bytes()]);
    Pair::new(&note, address)
}

/// Who a request is for the table, the strongest first.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Who {
    subject: Option<Hashed>,
    session: Option<Hashed>,
    address: Hashed,
}

impl Who {
    /// `subject` is the bytes of the subject of a token that the route
    /// verified. `holder` is the node of the policy, and `headers` are the
    /// ones of the request. A cookie or a header counts with 1 to 4096
    /// bytes, and the first one with the name.
    pub fn of(
        key: &HashKey,
        holder: Option<&Holder>,
        subject: Option<&[u8]>,
        headers: &http::HeaderMap,
        client: IpAddr,
    ) -> Self {
        let session = match holder {
            Some(Holder::Cookie(name)) => cookie(headers, name),
            Some(Holder::Header(name)) => headers.get(name.as_str()).map(|v| v.as_bytes()),
            None => None,
        };
        let session = session.filter(|v| !v.is_empty() && v.len() <= Given::MAX_HOLDER);
        let address = match client.to_canonical() {
            IpAddr::V4(ip) => key.hash(TAG_HOLDER, &[b"a", &ip.octets()]),
            IpAddr::V6(ip) => key.hash(TAG_HOLDER, &[b"a", &ip.octets()[..8]]),
        };
        Self {
            subject: subject.map(|bytes| key.hash(TAG_HOLDER, &[b"s", bytes])),
            session: session.map(|bytes| key.hash(TAG_HOLDER, &[b"c", bytes])),
            address,
        }
    }

    fn all(&self) -> impl Iterator<Item = Hashed> {
        [self.subject, self.session, Some(self.address)]
            .into_iter()
            .flatten()
    }

    /// The one that an answer gives its objects to.
    fn first(&self) -> Hashed {
        self.subject.or(self.session).unwrap_or(self.address)
    }

    /// The session, when it is the first: a value that the client writes
    /// itself, that nothing verified, and that it can change with every
    /// request.
    fn named_by_itself(&self) -> Option<Hashed> {
        self.session.filter(|_| self.subject.is_none())
    }
}

/// The value of the first cookie with this name, as the request wrote it.
pub(crate) fn cookie<'a>(headers: &'a http::HeaderMap, name: &str) -> Option<&'a [u8]> {
    let all = headers.get_all(http::header::COOKIE).into_iter();
    all.flat_map(|value| value.as_bytes().split(|byte| *byte == b';'))
        .find_map(|pair| {
            let pair = pair.trim_ascii();
            let at = pair.iter().position(|byte| *byte == b'=')?;
            (pair[..at].trim_ascii_end() == name.as_bytes()).then(|| pair[at + 1..].trim_ascii())
        })
}

/// What a tap does with an answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Read {
    /// Nothing, and why: the name of a result of the metric.
    No(&'static str),
    Yes,
    /// The answer is longer than the tap holds.
    Cut,
}

/// The copy of the answer of a request on a route that gives objects.
#[derive(Debug)]
pub struct Tap {
    limit: usize,
    body: Vec<u8>,
    read: Read,
}

impl Tap {
    /// A tap that holds at most `limit` bytes, the `max-bytes` of the
    /// policy. Nothing is allocated before an answer is read.
    pub fn new(limit: u32) -> Self {
        Self {
            limit: limit as usize,
            body: Vec::new(),
            read: Read::No("none"),
        }
    }

    /// The final header of an answer of the upstream. An answer of a
    /// second try starts the copy again.
    pub fn begin(&mut self, status: u16, headers: &http::HeaderMap) {
        self.body.clear();
        let whole = (200..300).contains(&status) && !matches!(status, 204..=206);
        self.read = match () {
            () if !whole => Read::No("status"),
            () if !json(headers) => Read::No("type"),
            () if encoded(headers) => Read::No("encoding"),
            () => Read::Yes,
        };
    }

    /// A part of the body, as the client gets it.
    pub fn push(&mut self, chunk: &[u8]) {
        if self.read != Read::Yes {
            return;
        }
        let room = self.limit.saturating_sub(self.body.len());
        let (taken, rest) = chunk.split_at(chunk.len().min(room));
        self.body.extend_from_slice(taken);
        if !rest.is_empty() {
            self.read = Read::Cut;
        }
    }
}

/// Whether the content type is JSON: `application/json`, or a type with
/// the suffix `+json`, whatever its parameters.
fn json(headers: &http::HeaderMap) -> bool {
    let Some(value) = headers.get(http::header::CONTENT_TYPE) else {
        return false;
    };
    let kind = value.as_bytes().split(|byte| *byte == b';').next();
    let kind = kind.unwrap_or_default().trim_ascii();
    let suffix = kind.len().saturating_sub(5);
    kind.eq_ignore_ascii_case(b"application/json")
        || (kind.len() > 5 && kind[suffix..].eq_ignore_ascii_case(b"+json"))
}

/// Whether the body has an encoding that the proxy does not read.
fn encoded(headers: &http::HeaderMap) -> bool {
    let all = headers.get_all(http::header::CONTENT_ENCODING).into_iter();
    all.flat_map(|value| value.as_bytes().split(|byte| *byte == b','))
        .any(|one| !one.trim_ascii().eq_ignore_ascii_case(b"identity"))
}

/// The places of an answer that are still followed at one point of it:
/// what is left of each pointer, and its kind.
type Followed<'a> = [Option<(&'a [Step], u8)>; Given::MAX_GIVES];

/// Where the IDs go, and how many more are taken.
struct Sink<'f> {
    found: &'f mut dyn FnMut(u8, &[u8]),
    left: usize,
    held: Held,
}

/// The whole number that was found last, with the kinds that it is an ID
/// of. It is held back until something follows it: a body that ends
/// within a number reads as a shorter number, and that one names another
/// object.
#[derive(Default)]
struct Held {
    text: [u8; 21],
    len: usize,
    kinds: [u8; Given::MAX_GIVES],
    count: usize,
}

impl Sink<'_> {
    fn id(&mut self, kind: u8, text: &[u8]) {
        if self.left > 0 && !text.is_empty() && text.len() <= Given::MAX_ID {
            self.left -= 1;
            (self.found)(kind, text);
        }
    }

    /// A whole number as an ID, once what follows it is known.
    fn hold(&mut self, kind: u8, text: &[u8]) {
        let held = &mut self.held;
        let room = held.count < held.kinds.len() && text.len() <= held.text.len();
        if self.left > 0 && room {
            self.left -= 1;
            held.text[..text.len()].copy_from_slice(text);
            held.len = text.len();
            held.kinds[held.count] = kind;
            held.count += 1;
        }
    }

    /// The number that was held is an ID: something followed it.
    fn release(&mut self) {
        let held = std::mem::take(&mut self.held);
        for kind in &held.kinds[..held.count] {
            (self.found)(*kind, &held.text[..held.len]);
        }
    }
}

/// What is followed below a member or an element that `fits` says the
/// next step of a pointer names. `None` when nothing is.
fn below<'a>(followed: &Followed<'a>, fits: impl Fn(&Step) -> bool) -> Option<Followed<'a>> {
    let mut next: Followed<'a> = [None; Given::MAX_GIVES];
    let mut any = false;
    for (slot, one) in next.iter_mut().zip(followed) {
        if let Some((path, kind)) = one
            && let Some((step, rest)) = path.split_first()
            && fits(step)
        {
            *slot = Some((rest, *kind));
            any = true;
        }
    }
    any.then_some(next)
}

/// A step as the index of an element, as RFC 6901 writes one: digits with
/// no zero before them.
fn index(step: &str) -> Option<usize> {
    let plain = step == "0" || !step.starts_with('0');
    let digits = !step.is_empty() && step.len() <= 9 && step.bytes().all(|b| b.is_ascii_digit());
    (plain && digits).then(|| step.parse().ok()).flatten()
}

/// One value of the answer, with what is followed at it. It builds
/// nothing: a value that no pointer leads through is skipped.
struct Walk<'a, 's, 'f> {
    followed: Followed<'a>,
    sink: &'s mut Sink<'f>,
}

impl Walk<'_, '_, '_> {
    /// A value that is a text or a whole number is an ID for every
    /// pointer that ends here.
    fn leaf(self, text: &[u8], number: bool) {
        let mut first = true;
        for (path, kind) in self.followed.iter().flatten() {
            if !path.is_empty() {
                continue;
            }
            // Another ID follows the number that was held, so that one
            // was whole.
            if std::mem::take(&mut first) {
                self.sink.release();
            }
            match number {
                true => self.sink.hold(*kind, text),
                false => self.sink.id(*kind, text),
            }
        }
    }
}

impl<'de> DeserializeSeed<'de> for Walk<'_, '_, '_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, from: D) -> Result<(), D::Error> {
        from.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Walk<'_, '_, '_> {
    type Value = ();

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_str<E>(self, text: &str) -> Result<(), E> {
        self.leaf(text.as_bytes(), false);
        Ok(())
    }

    fn visit_u64<E>(self, number: u64) -> Result<(), E> {
        let mut digits = [0; 20];
        self.leaf(decimal(number, &mut digits), true);
        Ok(())
    }

    fn visit_i64<E>(self, number: i64) -> Result<(), E> {
        // The parser gives a number below zero here, and the others above.
        let mut text = [b'-'; 21];
        let mut digits = [0; 20];
        let digits = decimal(number.unsigned_abs(), &mut digits);
        let end = 1 + digits.len();
        text[1..end].copy_from_slice(digits);
        let from = usize::from(number >= 0);
        self.leaf(&text[from..end], true);
        Ok(())
    }

    // A number with a fraction or an exponent names no object, and neither
    // does `true`, `false` or `null`.
    fn visit_f64<E>(self, _: f64) -> Result<(), E> {
        Ok(())
    }

    fn visit_bool<E>(self, _: bool) -> Result<(), E> {
        Ok(())
    }

    fn visit_unit<E>(self) -> Result<(), E> {
        Ok(())
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        let Walk { followed, sink } = self;
        let mut at = 0usize;
        loop {
            let fits = |step: &Step| match step {
                Step::Any => true,
                Step::Key(key) => index(key) == Some(at),
            };
            let more = match below(&followed, fits) {
                Some(followed) => {
                    let sink = &mut *sink;
                    seq.next_element_seed(Walk { followed, sink })?.is_some()
                }
                None => seq.next_element::<IgnoredAny>()?.is_some(),
            };
            if !more {
                return Ok(());
            }
            at = at.saturating_add(1);
        }
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        let Walk { followed, sink } = self;
        while let Some(next) = map.next_key_seed(Member(&followed))? {
            match next {
                Some(followed) => {
                    let sink = &mut *sink;
                    map.next_value_seed(Walk { followed, sink })?;
                }
                None => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }
        Ok(())
    }
}

/// The name of a member: what is followed below it. The name is compared
/// where the parser has it and copied nowhere.
struct Member<'m, 'a>(&'m Followed<'a>);

impl<'de, 'a> DeserializeSeed<'de> for Member<'_, 'a> {
    type Value = Option<Followed<'a>>;

    fn deserialize<D: Deserializer<'de>>(self, from: D) -> Result<Self::Value, D::Error> {
        from.deserialize_str(self)
    }
}

impl<'de, 'a> Visitor<'de> for Member<'_, 'a> {
    type Value = Option<Followed<'a>>;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the name of a member")
    }

    fn visit_str<E>(self, name: &str) -> Result<Self::Value, E> {
        Ok(below(self.0, |step| match step {
            Step::Any => true,
            Step::Key(key) => key == name,
        }))
    }
}

/// The digits of `number`, in `digits`.
fn decimal(mut number: u64, digits: &mut [u8; 20]) -> &[u8] {
    let mut at = digits.len();
    loop {
        at -= 1;
        digits[at] = b'0' + (number % 10) as u8;
        number /= 10;
        if number == 0 {
            return &digits[at..];
        }
    }
}

/// Gives `found` the IDs that `body` names at the places of `gives`, each
/// with its kind: a text of 1 to 128 bytes as it is, and a whole number as
/// its digits. At most 1024 of them, in one pass that builds no document.
/// Returns whether `body` is one whole JSON document. When it is not,
/// `found` still got what stands before the fault, without a number that
/// the body ends in: the end may have cut it, and the start of a number is
/// another number.
///
/// The walk goes as deep as a pointer has steps and no deeper. What
/// stands below that, and beside it, is skipped by the parser in a loop
/// that keeps one byte for each open bracket, so no answer makes it use
/// more stack than a pointer is long, however deep the answer nests.
pub fn ids(body: &[u8], gives: &[Gives], found: &mut dyn FnMut(u8, &[u8])) -> bool {
    let mut followed: Followed<'_> = [None; Given::MAX_GIVES];
    for (slot, one) in followed.iter_mut().zip(gives) {
        *slot = Some((one.path.as_slice(), one.kind));
    }
    let (left, held) = (Given::MAX_IDS, Held::default());
    let mut sink = Sink { found, left, held };
    let mut json = serde_json::Deserializer::from_slice(body);
    let walked = Walk {
        followed,
        sink: &mut sink,
    }
    .deserialize(&mut json);
    let whole = walked.is_ok() && json.end().is_ok();
    let last = &sink.held.text[..sink.held.len];
    if whole || !body.ends_with(last) {
        sink.release();
    }
    whole
}

/// A request that ended, for [`Keeper::observe`].
pub struct Finished<'a> {
    /// The `given` node of the policy that the request ran under.
    pub block: &'a Given,
    /// What the route of the request has to do with the objects.
    pub route: &'a GivenRoute,
    /// The object that the request asks for, from [`object`].
    pub asked: Option<Hashed>,
    pub who: Who,
    /// The final answer came from the upstream of the route, and no rule
    /// stopped the request or the answer.
    pub upstream: bool,
    /// The status that the client got.
    pub status: u16,
    /// The copy of the answer, on a route that gives.
    pub tap: Option<&'a Tap>,
    pub now: Tick,
}

/// What a client that asks for an object is to it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Verdict {
    Own,
    Foreign { again: bool },
    Ungiven { again: bool },
    Unknown,
}

/// The table of the process, which follows the policy.
#[derive(Default)]
pub struct Keeper {
    kept: ArcSwapOption<Table>,
    /// What the table had evicted when the metrics were last written.
    evicted: AtomicU64,
}

impl Keeper {
    /// Follows a policy that became active. Without the node there is no
    /// table. A policy that changes the memory starts with an empty one:
    /// nothing is lost but time, since what the table does not know is
    /// unknown and never foreign. Any other change keeps every slot, the
    /// time that a slot is kept included, which each call brings along.
    pub fn retain(&self, policy: &CompiledPolicy) {
        let wanted = policy.given.as_ref().map(|block| block.slots as usize);
        let kept = self.kept.load();
        match (wanted, kept.as_ref()) {
            (None, None) => {}
            (None, Some(_)) => self.kept.store(None),
            (Some(slots), Some(table)) if Table::slots_of(slots) == table.slots() => {}
            (Some(slots), _) => {
                self.kept.store(Some(Arc::new(Table::new(slots))));
                self.evicted.store(0, Ordering::Relaxed);
            }
        }
    }

    /// Whether the policy has the node.
    pub fn active(&self) -> bool {
        self.kept.load().is_some()
    }

    /// Writes the numbers of the table into the metrics.
    pub fn publish(&self, metrics: &Metrics) {
        let stats = self.kept.load().as_ref().map(|table| table.stats());
        let stats = stats.unwrap_or_default();
        metrics.given_entries(stats.used);
        let before = self.evicted.swap(stats.evicted, Ordering::Relaxed);
        metrics.given_objects("evicted", stats.evicted.saturating_sub(before));
    }

    /// Notes what another replica told of: an answer there gave
    /// an object to a client.
    pub fn learn(&self, pair: Pair, now: Tick, keep: Tick) {
        if let Some(table) = self.kept.load().as_ref() {
            table.give(pair, now, keep);
        }
    }

    /// What `done` asked for, and then what its answer gave: a request
    /// that does both is judged by what its client held before. `tell`
    /// gets every pair that another replica does not know of yet.
    /// Returns the record of a request for an object that its client was
    /// not given.
    pub fn observe(
        &self,
        key: &HashKey,
        done: &Finished<'_>,
        metrics: &Metrics,
        tell: &mut dyn FnMut(Pair),
    ) -> Option<GivenRecord> {
        let table = self.kept.load_full()?;
        let record = self.asked(&table, key, done, metrics);
        self.gave(&table, key, done, metrics, tell);
        record
    }

    fn asked(
        &self,
        table: &Table,
        key: &HashKey,
        done: &Finished<'_>,
        metrics: &Metrics,
    ) -> Option<GivenRecord> {
        let kind = done.block.kind(done.route.asks?)?;
        let object = done.asked?;
        // A request that was refused for who its client is says nothing
        // about the object: a client whose session ended asks for its own.
        if done.status == 401 {
            metrics.given_asked("unsigned");
            return None;
        }
        let (now, keep) = (done.now, done.block.keep_ticks);
        let verdict = verdict(table, key, kind, &object, &done.who, now, keep);
        let Some(verdict) = verdict else {
            metrics.behavior_error("lock");
            return None;
        };
        let (name, again) = match verdict {
            Verdict::Own => ("own", None),
            Verdict::Unknown => ("unknown", None),
            Verdict::Foreign { again } => (GivenRecord::FOREIGN, Some(again)),
            Verdict::Ungiven { again } => (GivenRecord::UNGIVEN, Some(again)),
        };
        metrics.given_asked(name);
        Some(GivenRecord {
            verdict: name,
            kind: kind.to_owned(),
            answered: done.upstream && done.status < 400,
            again: again?,
        })
    }

    fn gave(
        &self,
        table: &Table,
        key: &HashKey,
        done: &Finished<'_>,
        metrics: &Metrics,
        tell: &mut dyn FnMut(Pair),
    ) {
        let Some(tap) = done.tap.filter(|_| done.upstream) else {
            return;
        };
        let cut = match tap.read {
            Read::No(why) => return metrics.given_answer(why),
            Read::Yes => false,
            Read::Cut => true,
        };
        // An answer that the client got with another status is not the one
        // that was copied.
        if !(200..300).contains(&done.status) {
            return metrics.given_answer("status");
        }
        let first = done.who.first();
        let mut pairs = Vec::new();
        let whole = ids(&tap.body, &done.route.gives, &mut |kind, id| {
            if let Some(kind) = done.block.kind(kind) {
                pairs.push(Pair::new(&object(key, kind, id), &first));
            }
        });
        // The whole answer or nothing, unless it is the cut that ended it.
        if !whole && !cut {
            return metrics.given_answer("invalid");
        }
        metrics.given_answer(if cut { "cut" } else { "read" });
        // An answer that was not read to its end, or that names more than
        // is taken, is no list that the proxy knows the whole of.
        let partial = cut || pairs.len() >= Given::MAX_IDS;
        let (now, keep) = (done.now, done.block.keep_ticks);
        let mut counts = [0u64; 3];
        let mut give = |pair: Pair| match table.give(pair, now, keep) {
            Some(Gave::New) => {
                tell(pair);
                0
            }
            Some(Gave::Stale) => {
                tell(pair);
                1
            }
            Some(Gave::Again) => 1,
            Some(Gave::Everybody) => 2,
            None => {
                metrics.behavior_error("lock");
                1
            }
        };
        for pair in pairs {
            counts[give(pair)] += 1;
        }
        // A client that names itself can be another one with its next
        // request. Its address is noted with the session, so that it keeps
        // what the session was given when the application starts a new one.
        let session = done.who.named_by_itself();
        if let Some(session) = session {
            let holder = Pair::new(&session, &session).who;
            give(linked(key, &done.who.address, holder));
        }
        // The client was listed the objects of these kinds, whether the
        // list had one or not: by its address too when it names itself, so
        // that a new session does not hide that it has seen its list. A
        // list that was read in part says nothing of what it did not name.
        let mut noted = [None; Given::MAX_GIVES];
        for (at, one) in done.route.gives.iter().enumerate() {
            if partial || noted.contains(&Some(one.kind)) {
                continue;
            }
            if let Some(slot) = noted.get_mut(at) {
                *slot = Some(one.kind);
            }
            let Some(kind) = done.block.kind(one.kind) else {
                continue;
            };
            give(listed(key, kind, &first));
            if session.is_some() {
                give(listed(key, kind, &done.who.address));
            }
        }
        for (event, count) in ["new", "again", "everybody"].into_iter().zip(counts) {
            metrics.given_objects(event, count);
        }
    }
}

/// What the client of a request is to the object that it asks for. `None`
/// when the lock of the shard is poisoned.
fn verdict(
    table: &Table,
    key: &HashKey,
    kind: &str,
    object: &Hashed,
    who: &Who,
    now: Tick,
    keep: Tick,
) -> Option<Verdict> {
    // What the client was given under any name of itself: the one of now,
    // or the one from before it signed in.
    let mut names = who.all();
    if names.any(|holder| table.holds(Pair::new(object, &holder), now, keep)) {
        return Some(Verdict::Own);
    }
    // Or what a session was given that its address had before this one.
    let pair = Pair::new(object, &who.first());
    let holders = table.holders(pair.id, now, keep);
    let mut sessions = holders.into_iter().filter(|holder| *holder != 0);
    if sessions.any(|holder| table.holds(linked(key, &who.address, holder), now, keep)) {
        return Some(Verdict::Own);
    }
    Some(match table.ask(pair, now, keep)? {
        Asked::Own => Verdict::Own,
        Asked::Foreign { again } => Verdict::Foreign { again },
        Asked::Unknown { again } => {
            let was_listed = |holder: Hashed| table.holds(listed(key, kind, &holder), now, keep);
            if !who.all().any(was_listed) {
                return Some(Verdict::Unknown);
            }
            if !again {
                table.mark(pair, now, keep);
            }
            Verdict::Ungiven { again }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkgate_engine::given::steps;

    const KEEP: Tick = 36_000;

    fn key() -> HashKey {
        HashKey::new([7; 32])
    }

    fn block(holder: Option<Holder>) -> Given {
        Given {
            keep_ticks: KEEP,
            slots: 65_536,
            max_bytes: 1024,
            kinds: vec!["invoice".into(), "order".into()],
            holder,
            routes: vec![
                GivenRoute {
                    route: 0,
                    asks: None,
                    gives: vec![Gives {
                        kind: 1,
                        path: steps("/items/*/id").unwrap(),
                    }],
                },
                GivenRoute {
                    route: 1,
                    asks: Some(1),
                    gives: Vec::new(),
                },
            ],
        }
    }

    fn found(body: &str, pointers: &[(u8, &str)]) -> (Vec<(u8, String)>, bool) {
        let gives: Vec<Gives> = pointers
            .iter()
            .map(|(kind, pointer)| Gives {
                kind: *kind,
                path: steps(pointer).unwrap(),
            })
            .collect();
        let mut all = Vec::new();
        let whole = ids(body.as_bytes(), &gives, &mut |kind, id| {
            all.push((kind, String::from_utf8(id.to_vec()).unwrap()));
        });
        (all, whole)
    }

    fn texts(body: &str, pointer: &str) -> Vec<String> {
        let (all, whole) = found(body, &[(0, pointer)]);
        assert!(whole, "{body}");
        all.into_iter().map(|(_, id)| id).collect()
    }

    #[test]
    fn a_pointer_names_the_ids_of_an_answer() {
        let body = r#"{"items":[{"id":7,"name":"a"},{"id":"b-2"},{"id":-3},{"other":1}],"id":99}"#;
        assert_eq!(texts(body, "/items/*/id"), ["7", "b-2", "-3"]);
        assert_eq!(texts(body, "/id"), ["99"]);
        assert_eq!(texts(body, "/items/1/id"), ["b-2"]);
        assert_eq!(texts(body, "/items/01/id"), [""; 0]);
        assert_eq!(texts(body, "/none/*/id"), [""; 0]);
        // Every value of an object, and every element of an array.
        assert_eq!(texts(r#"{"a":{"id":1},"b":{"id":2}}"#, "/*/id"), ["1", "2"]);
        assert_eq!(texts(r#"[[1,2],[3]]"#, "/*/*"), ["1", "2", "3"]);
        // A name with an escape is the name that it stands for.
        assert_eq!(texts(r#"{"a\u002fb":{"~":5}}"#, "/a~1b/~0"), ["5"]);
        // The largest whole numbers that the parser reads.
        let ends = r#"[18446744073709551615,-9223372036854775808,0]"#;
        let all = ["18446744073709551615", "-9223372036854775808", "0"];
        assert_eq!(texts(ends, "/*"), all);
    }

    #[test]
    fn only_a_text_or_a_whole_number_is_an_id() {
        let body = r#"[1.5,1e3,true,null,"",{"id":1},[2],"ok",18446744073709551616]"#;
        assert_eq!(texts(body, "/*"), ["ok"]);
        let long = format!(r#"["{}","{}"]"#, "a".repeat(128), "a".repeat(129));
        assert_eq!(texts(&long, "/*"), ["a".repeat(128)]);
    }

    #[test]
    fn an_answer_gives_at_most_its_bound_and_is_read_to_its_end() {
        let many: Vec<String> = (0..Given::MAX_IDS + 50).map(|n| n.to_string()).collect();
        let body = format!("[{}]", many.join(","));
        let (all, whole) = found(&body, &[(0, "/*")]);
        assert!(whole);
        assert_eq!(all.len(), Given::MAX_IDS);
    }

    #[test]
    fn two_pointers_are_followed_in_one_pass() {
        let body = r#"{"orders":[{"id":1,"invoice":{"id":"i-1"}}],"invoice":{"id":"i-2"}}"#;
        let pointers = [
            (1, "/orders/*/id"),
            (0, "/orders/*/invoice/id"),
            (0, "/invoice/id"),
        ];
        let (all, whole) = found(body, &pointers);
        assert!(whole);
        let wanted = [(1, "1"), (0, "i-1"), (0, "i-2")].map(|(k, id)| (k, id.to_owned()));
        assert_eq!(all, wanted);
    }

    #[test]
    fn a_body_that_is_no_document_says_so_and_gives_what_stands_before() {
        for body in [
            "",
            "{",
            r#"{"items":[{"id":1},"#,
            r#"{"items":[]} x"#,
            "nul",
        ] {
            assert!(!found(body, &[(0, "/items/*/id")]).1, "{body}");
        }
        let (all, whole) = found(r#"{"items":[{"id":1},{"id":2},{"i"#, &[(0, "/items/*/id")]);
        assert!(!whole);
        assert_eq!(all.len(), 2);
        // A body that ends in a number may end within it: 4410 is no
        // object that the answer named, and neither is 12 for 12.5. A
        // text is whole or it is none.
        let ids = |body: &str| found(body, &[(0, "/items/*/id"), (1, "/items/*/id")]).0;
        let one = [(0, "1".to_owned()), (1, "1".to_owned())];
        for cut in [
            r#"{"items":[{"id":1},{"id":4410"#,
            r#"{"items":[{"id":1},{"id":12"#,
            r#"{"items":[{"id":1},{"id":-7"#,
            r#"{"items":[{"id":1},{"id":"ab"#,
            r#"{"items":[{"id":1},{"id":1"#,
        ] {
            assert_eq!(ids(cut), one, "{cut}");
        }
        // Once something follows the number it is whole.
        let two = [
            one[0].clone(),
            one[1].clone(),
            (0, "12".to_owned()),
            (1, "12".to_owned()),
        ];
        for cut in [
            r#"{"items":[{"id":1},{"id":12}"#,
            r#"{"items":[{"id":1},{"id":12 "#,
            r#"{"items":[{"id":1},{"id":12,"n":4"#,
        ] {
            assert_eq!(ids(cut), two, "{cut}");
        }
        // Deeper than any stack of calls would go. What no pointer
        // follows is skipped in a loop, so the body is read to its end
        // and is whole. It names nothing: an array is no ID.
        let deep = format!("{}1{}", "[".repeat(100_000), "]".repeat(100_000));
        assert_eq!(found(&deep, &[(0, "/*")]), (Vec::new(), true));
        // A pointer of eight steps follows eight levels of it and no more.
        assert_eq!(found(&deep, &[(0, "/*/*/*/*/*/*/*/*")]), (Vec::new(), true));
        let eight = format!("{}7{}", "[".repeat(8), "]".repeat(8));
        let seven = [(0, "7".to_owned())];
        assert_eq!(
            found(&eight, &[(0, "/*/*/*/*/*/*/*/*")]),
            (seven.to_vec(), true)
        );
        // A deep body that ends early is not whole, and still no stack.
        let open = "[".repeat(100_000);
        assert_eq!(found(&open, &[(0, "/*")]), (Vec::new(), false));
    }

    fn headers(pairs: &[(&'static str, &'static str)]) -> http::HeaderMap {
        let mut map = http::HeaderMap::new();
        for (name, value) in pairs {
            map.append(*name, http::HeaderValue::from_static(value));
        }
        map
    }

    #[test]
    fn a_tap_reads_a_json_answer_of_the_application_and_no_other() {
        let json = headers(&[("content-type", "application/json; charset=utf-8")]);
        let mut tap = Tap::new(8);
        tap.push(b"early");
        assert!(tap.body.is_empty());
        tap.begin(200, &json);
        tap.push(b"12345");
        tap.push(b"678");
        assert_eq!(
            (tap.body.as_slice(), tap.read),
            (&b"12345678"[..], Read::Yes)
        );
        tap.push(b"9");
        assert_eq!((tap.body.len(), tap.read), (8, Read::Cut));
        // A second try starts again.
        tap.begin(
            201,
            &headers(&[("content-type", "application/problem+JSON")]),
        );
        assert_eq!((tap.body.len(), tap.read), (0, Read::Yes));
        for status in [199, 204, 205, 206, 301, 404, 500] {
            tap.begin(status, &json);
            assert_eq!(tap.read, Read::No("status"), "{status}");
        }
        for kind in ["text/html", "application/jsonp", "+json", "json"] {
            tap.begin(200, &headers(&[("content-type", kind)]));
            assert_eq!(tap.read, Read::No("type"), "{kind}");
        }
        tap.begin(200, &http::HeaderMap::new());
        assert_eq!(tap.read, Read::No("type"));
        let packed = [
            ("content-type", "application/json"),
            ("content-encoding", "gzip"),
        ];
        tap.begin(200, &headers(&packed));
        assert_eq!(tap.read, Read::No("encoding"));
        let plain = [
            ("content-type", "application/json"),
            ("content-encoding", "identity"),
        ];
        tap.begin(200, &headers(&plain));
        assert_eq!(tap.read, Read::Yes);
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn a_client_is_its_subject_then_its_session_then_its_address() {
        let key = key();
        let cookies = headers(&[
            ("cookie", "a=1; session = s-1 ;b=2"),
            ("cookie", "session=s-2"),
        ]);
        let by_cookie = Holder::Cookie("session".into());
        let who = Who::of(&key, Some(&by_cookie), None, &cookies, ip("192.0.2.1"));
        assert_eq!(who.first(), key.hash(TAG_HOLDER, &[b"c", b"s-1"]));
        assert_eq!(who.named_by_itself(), Some(who.first()));
        assert_eq!(who.all().count(), 2);
        // A subject comes first, and the others still count.
        let signed = Who::of(
            &key,
            Some(&by_cookie),
            Some(b"u-1"),
            &cookies,
            ip("192.0.2.1"),
        );
        assert_eq!(signed.first(), key.hash(TAG_HOLDER, &[b"s", b"u-1"]));
        assert_eq!(signed.named_by_itself(), None);
        assert_eq!(signed.all().count(), 3);
        // No cookie of the name, an empty one and one that is too long.
        let long: &'static str =
            Box::leak(format!("session={}", "x".repeat(4097)).into_boxed_str());
        for value in ["sessions=1", "session=", long, "xsession=1"] {
            let none = Who::of(
                &key,
                Some(&by_cookie),
                None,
                &headers(&[("cookie", value)]),
                ip("192.0.2.1"),
            );
            assert_eq!(none.all().count(), 1, "{value}");
            assert_eq!(none.named_by_itself(), None);
        }
        let by_header = Holder::Header("x-session".into());
        let named = headers(&[("x-session", "s-1")]);
        let who = Who::of(&key, Some(&by_header), None, &named, ip("192.0.2.1"));
        assert_eq!(who.first(), key.hash(TAG_HOLDER, &[b"c", b"s-1"]));
        // An IPv6 address is its /64, and a mapped one its IPv4 address.
        let none = http::HeaderMap::new();
        let of = |address: &str| Who::of(&key, None, None, &none, ip(address)).first();
        assert_eq!(of("2001:db8:1:2::1"), of("2001:db8:1:2:ffff::9"));
        assert_ne!(of("2001:db8:1:2::1"), of("2001:db8:1:3::1"));
        assert_eq!(of("::ffff:192.0.2.1"), of("192.0.2.1"));
    }

    struct World {
        key: HashKey,
        block: Given,
        keeper: Keeper,
        metrics: Metrics,
        told: Vec<Pair>,
    }

    impl World {
        fn new(holder: Option<Holder>) -> Self {
            let block = block(holder);
            let keeper = Keeper::default();
            let policy = CompiledPolicy {
                given: Some(block.clone()),
                ..CompiledPolicy::default()
            };
            keeper.retain(&policy);
            Self {
                key: key(),
                block,
                keeper,
                metrics: Metrics::new().unwrap(),
                told: Vec::new(),
            }
        }

        fn who(&self, subject: Option<&str>, session: Option<&'static str>, address: &str) -> Who {
            let mut map = http::HeaderMap::new();
            if let Some(session) = session {
                map.append("x-session", http::HeaderValue::from_static(session));
            }
            let subject = subject.map(str::as_bytes);
            Who::of(
                &self.key,
                self.block.holder.as_ref(),
                subject,
                &map,
                ip(address),
            )
        }

        /// An answer of the route that lists, with these IDs.
        fn lists(&mut self, who: Who, ids: &[&str], now: Tick) {
            let items: Vec<String> = ids.iter().map(|id| format!(r#"{{"id":"{id}"}}"#)).collect();
            let body = format!(r#"{{"items":[{}]}}"#, items.join(","));
            let mut tap = Tap::new(self.block.max_bytes);
            tap.begin(200, &headers(&[("content-type", "application/json")]));
            tap.push(body.as_bytes());
            let done = Finished {
                block: &self.block,
                route: &self.block.routes[0],
                asked: None,
                who,
                upstream: true,
                status: 200,
                tap: Some(&tap),
                now,
            };
            let told = &mut self.told;
            let record = self
                .keeper
                .observe(&self.key, &done, &self.metrics, &mut |pair| told.push(pair));
            assert_eq!(record, None);
        }

        /// A request for the order `id`, which the application answers
        /// with `status`.
        fn asks(
            &mut self,
            who: Who,
            id: &str,
            status: u16,
            now: Tick,
        ) -> Option<(&'static str, bool, bool)> {
            let done = Finished {
                block: &self.block,
                route: &self.block.routes[1],
                asked: Some(object(&self.key, "order", id.as_bytes())),
                who,
                upstream: true,
                status,
                tap: None,
                now,
            };
            let record = self
                .keeper
                .observe(&self.key, &done, &self.metrics, &mut |_| {})?;
            assert_eq!(record.kind, "order");
            Some((record.verdict, record.answered, record.again))
        }
    }

    #[test]
    fn a_client_that_asks_for_what_another_was_given_is_recorded_once() {
        let mut world = World::new(None);
        let (ann, bob) = (
            world.who(Some("ann"), None, "192.0.2.1"),
            world.who(Some("bob"), None, "192.0.2.2"),
        );
        world.lists(ann, &["1", "2"], 10);
        world.lists(bob, &["3"], 10);
        // Two orders and the note of the list for each client.
        assert_eq!(world.told.len(), 5);
        assert_eq!(world.asks(ann, "1", 200, 20), None);
        assert_eq!(world.asks(bob, "3", 200, 20), None);
        // The application answered: broken object authorization.
        assert_eq!(
            world.asks(bob, "1", 200, 20),
            Some(("foreign", true, false))
        );
        assert_eq!(
            world.asks(bob, "1", 403, 21),
            Some(("foreign", false, true))
        );
        assert_eq!(
            world.asks(bob, "2", 404, 21),
            Some(("foreign", false, false))
        );
        // Nobody was given 9, and bob has seen his list.
        assert_eq!(
            world.asks(bob, "9", 404, 22),
            Some(("ungiven", false, false))
        );
        assert_eq!(
            world.asks(bob, "9", 404, 23),
            Some(("ungiven", false, true))
        );
        // A client that was listed nothing says nothing by asking.
        let eve = world.who(Some("eve"), None, "192.0.2.3");
        assert_eq!(world.asks(eve, "9", 404, 23), None);
        assert_eq!(
            world.asks(eve, "1", 200, 23),
            Some(("foreign", true, false))
        );
        // The application gives it to bob, and it is his.
        world.lists(bob, &["1"], 30);
        assert_eq!(world.asks(bob, "1", 200, 31), None);
        // After the time that the table keeps, nothing is known.
        assert_eq!(world.asks(eve, "2", 200, 40 + KEEP), None);
    }

    #[test]
    fn the_same_list_again_tells_the_replicas_nothing_until_it_is_stale() {
        let mut world = World::new(None);
        let ann = world.who(Some("ann"), None, "192.0.2.1");
        world.lists(ann, &["1"], 10);
        assert_eq!(world.told.len(), 2);
        world.lists(ann, &["1"], 20);
        assert_eq!(world.told.len(), 2);
        world.lists(ann, &["1"], 20 + KEEP / 4 + 1);
        assert_eq!(world.told.len(), 4);
    }

    #[test]
    fn a_client_keeps_what_it_was_given_under_another_name_of_itself() {
        let mut world = World::new(Some(Holder::Header("x-session".into())));
        // Listed before it signed in, by its session.
        let before = world.who(None, Some("s-1"), "192.0.2.1");
        world.lists(before, &["1"], 10);
        let signed = world.who(Some("ann"), Some("s-1"), "192.0.2.1");
        assert_eq!(world.asks(signed, "1", 200, 20), None);
        // With a new session at the same address it keeps what the old
        // one was given, and it has still seen its list.
        let renamed = world.who(None, Some("s-2"), "192.0.2.1");
        assert_eq!(world.asks(renamed, "1", 200, 20), None);
        assert_eq!(
            world.asks(renamed, "9", 404, 20),
            Some(("ungiven", false, false))
        );
        // With the old session at a new address too.
        let moved = world.who(None, Some("s-1"), "192.0.2.7");
        assert_eq!(world.asks(moved, "1", 200, 20), None);
        // Another address with a session of its own was given nothing and
        // was listed nothing.
        let other = world.who(None, Some("s-3"), "192.0.2.9");
        assert_eq!(
            world.asks(other, "1", 200, 20),
            Some(("foreign", true, false))
        );
        assert_eq!(world.asks(other, "9", 404, 20), None);
        // A request that was refused for who it is from says nothing.
        assert_eq!(world.asks(other, "1", 401, 20), None);
        // An order, the note of the session at its address, and the note
        // of the list for the session and for the address.
        assert_eq!(world.told.len(), 4);
    }

    #[test]
    fn an_answer_that_was_not_read_gives_nothing() {
        let world = World::new(None);
        let ann = world.who(Some("ann"), None, "192.0.2.1");
        let block = world.block.clone();
        let json = headers(&[("content-type", "application/json")]);
        let gives = |body: &[u8], upstream: bool, status: u16| {
            let mut tap = Tap::new(block.max_bytes);
            tap.begin(200, &json);
            tap.push(body);
            let done = Finished {
                block: &block,
                route: &block.routes[0],
                asked: None,
                who: ann,
                upstream,
                status,
                tap: Some(&tap),
                now: 10,
            };
            let mut told = 0;
            world
                .keeper
                .observe(&world.key, &done, &world.metrics, &mut |_| told += 1);
            told
        };
        let body = br#"{"items":[{"id":"1"}]}"#;
        // Stopped by a rule of the answer, a broken document, and an
        // answer that the client got with another status.
        assert_eq!(gives(body, false, 200), 0);
        assert_eq!(gives(br#"{"items":[{"id":"1"}]"#, true, 200), 0);
        assert_eq!(gives(body, true, 502), 0);
        assert_eq!(gives(body, true, 200), 2);
        // A list that is cut gives what stands before the cut.
        let long = format!(
            r#"{{"items":[{{"id":"2"}},{{"id":"{}"}}]}}"#,
            "x".repeat(2000)
        );
        assert_eq!(gives(long.as_bytes(), true, 200), 1);
    }

    #[test]
    fn a_list_that_was_read_in_part_is_no_list_that_its_client_knows() {
        let mut world = World::new(None);
        let ann = world.who(Some("ann"), None, "192.0.2.1");
        // More than the 1024 bytes that the block reads of an answer.
        let names: Vec<String> = (0..200).map(|n| format!("id-{n:03}")).collect();
        let ids: Vec<&str> = names.iter().map(String::as_str).collect();
        world.lists(ann, &ids, 10);
        // She holds what stood before the cut, and an order from behind
        // it is one that nothing is known of: it may be hers.
        assert_eq!(world.asks(ann, "id-000", 200, 20), None);
        assert_eq!(world.asks(ann, "id-150", 200, 20), None);
        // A list that was read to its end is one that she knows.
        world.lists(ann, &["a"], 30);
        let ungiven = Some((GivenRecord::UNGIVEN, true, false));
        assert_eq!(world.asks(ann, "id-151", 200, 40), ungiven);
    }

    #[test]
    fn a_policy_without_the_node_keeps_no_table() {
        let keeper = Keeper::default();
        let none = CompiledPolicy::default();
        keeper.retain(&none);
        assert!(!keeper.active());
        let with = |slots| CompiledPolicy {
            given: Some(Given {
                slots,
                ..block(None)
            }),
            ..CompiledPolicy::default()
        };
        keeper.retain(&with(65_536));
        let first = keeper.kept.load_full().unwrap();
        keeper.learn(Pair::told(5, 6).unwrap(), 1, KEEP);
        // The same memory keeps the table, and another one starts anew.
        keeper.retain(&with(65_536));
        assert!(Arc::ptr_eq(&first, &keeper.kept.load_full().unwrap()));
        assert_eq!(first.stats().used, 1);
        keeper.retain(&with(131_072));
        assert_eq!(keeper.kept.load_full().unwrap().stats().used, 0);
        keeper.retain(&none);
        assert!(!keeper.active());
    }
}
