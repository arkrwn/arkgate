//! The signals, the scores and the stages: what one observation does to
//! the cell of its entity. See sections 6 to 8 of the design.
//!
//! **Determinism.** Everything is an integer and nothing reads a clock, so
//! the same observations in the same order give the same cells and the same
//! verdicts on every platform.
//!
//! **Cost.** One observation is one lookup in a shard, a window update and
//! a set insertion for each signal that it is a sample of, the tests of
//! those signals, 3 score decays and 8 stage steps per score. It hashes
//! nothing, allocates nothing and has no loop over anything that a client
//! can make longer: the names of query parameters of one request are at
//! most [`ir::BehaviorSignalId::MAX_NAMES`].
//!
//! **Time.** The tick of an observation only moves the clock of the shard.
//! The cell is updated at that clock, which never goes back, so an
//! observation with an older tick counts as one at the newest tick.
//!
//! Choices that the design leaves open:
//!
//! - A signal is tested at an observation that adds a sample to it: a
//!   failed login for the two login signals, a `404` or `405` for
//!   `enumeration`. Other requests of the entity do not make it fire again,
//!   so a burst inside one bucket contributes once.
//! - A distinct set spans one window per generation. It holds the values of
//!   the window and of up to one window before it, never fewer.
//! - The cooldown is one flag per signal: it has fired in the newest bucket
//!   of its own window. A sample in a later bucket clears the flag before it
//!   is counted, so no firing is lost however far apart two are.
//! - A stage has no `hold` yet and ends after [`MAX_HOLD`], the default of
//!   `max-hold`. Every change of a stage starts that time again.
//!
//! **The order of the routes**. A request on a route of the order
//! is one more window update or two, at most four bit tests and a move of
//! four bytes. The order is read from the policy and nothing is learned
//! here: the same requests give the same verdicts under the same policy.
//!
//! **Exploration**. Four signals count what a client does that
//! maps an application instead of using it: requests on many of its routes,
//! answers that refuse what was sent on several routes, answers `403` over
//! many paths, and many different names of query parameters. Routes are
//! counted exactly, one bit for each, and paths and names as an estimate
//! over keyed hashes, as every other set.

use std::num::NonZeroU32;

use arkgate_engine::ReasonCode;
use arkgate_engine::ir;

use crate::cell::{AUTH, BOT, RECON, SCORES, SIGNALS, TRAIL};
use crate::{Cell, DistinctSet, Estimate, Hashed, Score, Shard, Tick, Window, window};

/// The longest that a stage lasts without a change: one hour.
pub const MAX_HOLD: Tick = 36_000;
/// The tag of the keyed hash of a client address, see [`crate::HashKey`].
pub const TAG_IP: u8 = 1;
/// The tag of the keyed hash of an account name.
pub const TAG_ACCOUNT: u8 = 2;
/// The tag of the keyed hash of a path.
pub const TAG_PATH: u8 = 3;
/// The tag of the keyed hash of an object ID with its route.
pub const TAG_OBJECT: u8 = 4;
/// The tag of the keyed hash of the network of a client address: its `/24`
/// or its `/48`.
pub const TAG_NETWORK: u8 = 5;
/// The tag of the keyed hash of the subject of a verified token.
pub const TAG_SUBJECT: u8 = 6;
/// The tag of the keyed hash of the name of a query parameter.
pub const TAG_NAME: u8 = 7;
/// An object of a kind that an answer names or a request asks for: the name of the kind and the ID.
pub const TAG_GIVEN: u8 = 8;
/// A client as the holder of objects: what it is by, and the value.
pub const TAG_HOLDER: u8 = 9;
/// The note that a client was listed the objects of a kind.
pub const TAG_LISTED: u8 = 10;
/// The note that an address had a session that an answer gave objects to.
pub const TAG_LINKED: u8 = 11;
/// A client or a session for the shapes of its connections.
pub const TAG_SHAPE: u8 = 12;
/// A client for its prompts.
pub const TAG_PROMPT: u8 = 13;

const _: () = assert!(ir::BehaviorScoreId::Auth as usize == AUTH);
const _: () = assert!(ir::BehaviorScoreId::Bot as usize == BOT);
const _: () = assert!(ir::BehaviorScoreId::Recon as usize == RECON);

/// How a login ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Login {
    Failure,
    Success,
}

/// The object that a request on a route with the role `object` named, see
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Object {
    /// The keyed hash of the route and the ID.
    pub id: Hashed,
    /// The ID as a number, when it is one of digits only.
    pub number: Option<u64>,
    /// The route, so that the numbers of two routes are not one walk.
    pub route: u16,
    /// The answer refused the object or did not find it: `401`, `403` or
    /// `404` from the upstream.
    pub denied: bool,
}

/// The names of the query parameters of one request, for
/// `parameter-probing`: for each name seven bits of its keyed hash, and
/// never the name. At most [`ir::BehaviorSignalId::MAX_NAMES`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Names {
    bits: [u8; ir::BehaviorSignalId::MAX_NAMES],
    len: u8,
}

impl Names {
    /// No name.
    pub const NONE: Self = Self {
        bits: [0; ir::BehaviorSignalId::MAX_NAMES],
        len: 0,
    };

    /// The names from the keyed hash of each. More than the most are cut.
    pub fn of(hashed: impl IntoIterator<Item = Hashed>) -> Self {
        let mut out = Self::NONE;
        for (slot, name) in out.bits.iter_mut().zip(hashed) {
            *slot = name.as_bytes()[15] & 0x7f;
            out.len += 1;
        }
        out
    }

    /// The names from their bits, as another replica sent them. `None`
    /// when there are more than the most or a bit is none of the 128.
    pub fn from_bits(bits: &[u8]) -> Option<Self> {
        if bits.len() > ir::BehaviorSignalId::MAX_NAMES || bits.iter().any(|bit| *bit > 0x7f) {
            return None;
        }
        let mut out = Self::NONE;
        out.bits[..bits.len()].copy_from_slice(bits);
        out.len = bits.len() as u8;
        Some(out)
    }

    /// One bit of 128 for each name.
    pub fn bits(&self) -> &[u8] {
        &self.bits[..usize::from(self.len).min(self.bits.len())]
    }

    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

/// What a request gave for the signals of exploration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Explored {
    /// The upstream refused what the request sent: one of
    /// [`ir::BehaviorSignalId::INPUT_REFUSALS`].
    pub input: bool,
    /// The path, when the upstream answered `403` on a route with the role
    /// `api`. A sign-in that fails and an object that is refused have
    /// signals of their own.
    pub forbidden: Option<Hashed>,
    /// The names of the query parameters.
    pub names: Names,
}

impl Explored {
    /// Nothing of it.
    pub const NONE: Self = Self {
        input: false,
        forbidden: None,
        names: Names::NONE,
    };
}

/// What one request gave: classes and keyed hashes, never a name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Observation {
    pub now: Tick,
    pub login: Option<Login>,
    /// The account of a failed login on a route that names one.
    pub account: Option<Hashed>,
    /// The path, when the answer was `404` or `405`.
    pub not_found: Option<Hashed>,
    /// The object of a request on a route with the role `object`.
    pub object: Option<Object>,
    /// The network that the request came from, for `identity-change`. Only
    /// the cell of a subject counts it.
    pub network: Option<Hashed>,
    /// The position of the route of the request in the policy, for
    /// `unusual-order`, and for the signals that count different
    /// routes.
    pub route: Option<u16>,
    /// What the signals of exploration count.
    pub explored: Explored,
}

impl Observation {
    /// Derives the classes as section 5 of the design does. `route` is the
    /// `behavior` node of the matched route, and `token_refused` says that
    /// the proxy answered `JWT_INVALID` itself. `upstream` says that the
    /// answer came from the upstream of the route: a local answer of the
    /// proxy is no sign-in success or failure, while a refused token is a
    /// failure on any route.
    pub fn of(
        now: Tick,
        route: Option<&ir::RouteBehavior>,
        status: u16,
        token_refused: bool,
        account: Option<Hashed>,
        path: Hashed,
        upstream: bool,
    ) -> Self {
        let on_login = route.filter(|node| node.role == ir::BehaviorRole::Login);
        // On a route that names the account, only a request that carried
        // one is a sign-in attempt. A page view on the same path is neither
        // a success nor a failure.
        let on_login = on_login.filter(|node| node.account.is_none() || account.is_some());
        let failed = upstream && on_login.is_some_and(|node| node.failure_status.contains(&status));
        let login = match on_login {
            _ if token_refused || failed => Some(Login::Failure),
            Some(_) if upstream && status < 400 => Some(Login::Success),
            _ => None,
        };
        Self {
            now,
            login,
            account: account.filter(|_| failed),
            not_found: matches!(status, 404 | 405).then_some(path),
            object: None,
            network: None,
            route: None,
            explored: Explored {
                input: upstream && ir::BehaviorSignalId::INPUT_REFUSALS.contains(&status),
                // A `403` on a sign-in is a failed sign-in and on an object
                // a refused object: each has a signal of its own.
                forbidden: (upstream
                    && status == 403
                    && route.is_none_or(|node| node.role == ir::BehaviorRole::Api))
                .then_some(path),
                names: Names::NONE,
            },
        }
    }

    /// The same observation with the names of its query parameters.
    #[must_use]
    pub const fn with_names(mut self, names: Names) -> Self {
        self.explored.names = names;
        self
    }

    /// The same observation with the position of its route in the policy.
    #[must_use]
    pub const fn on_route(mut self, route: u16) -> Self {
        self.route = Some(route);
        self
    }

    /// The same observation with the network that the request came from.
    #[must_use]
    pub const fn from_network(mut self, network: Hashed) -> Self {
        self.network = Some(network);
        self
    }

    /// The same observation with the object that the request named. Only an
    /// answer of the upstream says something about an object: a request that
    /// the proxy stopped itself never asked for it, so it is not counted.
    /// `id` is the keyed hash of the route and the ID, `number` the ID when
    /// it is one of digits, and `route` the place of the route in the policy.
    #[must_use]
    pub fn with_object(
        mut self,
        id: Hashed,
        number: Option<u64>,
        route: u16,
        status: u16,
        upstream: bool,
    ) -> Self {
        if upstream {
            self.object = Some(Object {
                id,
                number,
                route,
                denied: matches!(status, 401 | 403 | 404),
            });
        }
        self
    }
}

/// One firing of a signal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fired {
    /// What it added to each of its scores: `weight * confidence / 100`.
    pub contribution: u8,
    /// 50, 75 or 100.
    pub confidence: u8,
    /// The samples in the window.
    pub samples: u32,
}

/// What an observation did. It is a record and never an action.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Verdict {
    /// By the order of [`ir::BehaviorSignalId`].
    pub fired: [Option<Fired>; SIGNALS],
    /// By the order of [`ir::BehaviorScoreId`], each from 0 to 1000.
    pub scores: [u16; SCORES],
    /// The stage of each score. Zero is no stage.
    pub levels: [u8; SCORES],
    /// The stage of each score before this observation, read under the same
    /// shard lock. A caller can count a stage entry without looking up the
    /// cell a second time.
    pub previous: [u8; SCORES],
    /// The table had no slot for the entity. The verdict is that of a new
    /// cell and nothing was kept. [`crate::Stats::refused`] counts it.
    pub refused: bool,
    /// The signals of the block that this observation was a sample of, one
    /// bit each by the order of [`ir::BehaviorSignalId`]: a failed sign-in,
    /// a path that does not exist, a step to the next number and so on. A
    /// sample is not a firing: it is one of the events that a signal counts.
    pub sampled: u16,
    /// The request was on a route of the order: `true` when it
    /// was in order and `false` when it was not. `None` on every other
    /// route, in the cell of a network and without an order.
    pub hop: Option<bool>,
}

/// The samples that are a failure of the request by themselves: a failed
/// sign-in, a path that does not exist, a step to the neighbour of the last
/// number and an object that was refused or missing. A request for an
/// object and a sighting of a subject are samples too and are no failure,
/// so they are not among these. A request out of order is one that only
/// the cell of an address or of a subject counts, so the network of a
/// request never has it. Of the signals of exploration, an answer
/// that refuses what was sent and an answer `403` are failures, and a
/// request on a route and a name of a parameter are not. One bit each as
/// in [`Verdict::sampled`].
pub const FAILURE_SAMPLES: u16 = 0b0110_0001_1111;

const _: () = assert!(
    FAILURE_SAMPLES
        == 0b1_1111
            | 1 << ir::BehaviorSignalId::InputProbing as usize
            | 1 << ir::BehaviorSignalId::AccessProbing as usize
);
const _: () = assert!(ir::BehaviorSignalId::ALL.len() == SIGNALS);
const _: () = assert!(SIGNALS <= u16::BITS as usize);

struct Signal {
    /// A bucket of the window.
    width: NonZeroU32,
    /// A generation of the distinct set.
    span: NonZeroU32,
    min: u32,
    distinct: u16,
    weight: u32,
}

/// The order of the routes of a policy, ready for a request.
struct Order {
    gap: Tick,
    /// For the position of a route in the policy its place plus one. Zero:
    /// the route is not in the order.
    places: Vec<u8>,
    first: u64,
    after: Vec<u64>,
    mark: u16,
}

impl Order {
    fn new(order: &ir::BehaviorOrder) -> Self {
        let most = ir::Behavior::MAX_ORDER_ROUTES;
        let routes = || order.routes.iter().take(most);
        let length = routes().max().map_or(0, |last| usize::from(*last) + 1);
        let mut places = vec![0u8; length];
        for (place, route) in routes().enumerate() {
            // At most 64, and `length` is above every position.
            places[usize::from(*route)] = place as u8 + 1;
        }
        Self {
            gap: order.gap_ticks,
            places,
            first: order.first,
            after: order.after.iter().take(most).copied().collect(),
            mark: order.mark.max(1),
        }
    }

    /// The place of the route at `route` of the policy.
    fn place(&self, route: u16) -> Option<u8> {
        self.places.get(usize::from(route))?.checked_sub(1)
    }

    /// Whether a request on the place `to` is in order after the places of
    /// `trail`: a visit starts with it, or it follows one of them.
    fn usual(&self, trail: [u8; TRAIL], to: u8) -> bool {
        let bit = 1u64 << (to & 63);
        let follows = |from: u8| {
            let row = from
                .checked_sub(1)
                .and_then(|at| self.after.get(usize::from(at)));
            row.is_some_and(|row| row & bit != 0)
        };
        self.first & bit != 0 || trail.into_iter().any(follows)
    }
}

/// A compiled `behavior` block, ready to take observations. It holds the
/// values that an observation reads, without borrowing the policy, and no
/// state of a client: that is in the cells. Build it once per table, not on
/// each request.
pub struct Analyzer {
    signals: [Option<Signal>; SIGNALS],
    scores: [Option<(NonZeroU32, Vec<ir::BehaviorStage>)>; SCORES],
    /// What the thresholds of a signal are multiplied by in the cell of a
    /// network.
    network_factor: u32,
    /// The order of the routes.
    order: Option<Order>,
    /// For the position of a route in the policy its rank among the routes
    /// that the block counts, plus one. Zero: the block does not
    /// count the route. The rank is the bit of the route in a set.
    ranks: Vec<u8>,
}

/// The ranks of the routes that a block counts, by their position.
fn ranks(routes: &[u16]) -> Vec<u8> {
    let routes = || routes.iter().take(ir::Behavior::MAX_ROUTES);
    let length = routes().max().map_or(0, |last| usize::from(*last) + 1);
    let mut ranks = vec![0u8; length];
    for (rank, route) in routes().enumerate() {
        // At most 64, and `length` is above every position.
        ranks[usize::from(*route)] = rank as u8 + 1;
    }
    ranks
}

fn ticks(value: u32) -> NonZeroU32 {
    NonZeroU32::new(value).unwrap_or(NonZeroU32::MIN)
}

impl Analyzer {
    /// Reads the block. The compiler has checked every value. One that it
    /// would refuse is clamped here and cannot panic. The stages are copied
    /// here, so the Analyzer can live beside the snapshot that it came from.
    pub fn new(policy: &ir::Behavior) -> Self {
        Self::divided(policy, 1)
    }

    /// As [`Analyzer::new`] with the `min-samples` and the `distinct` of
    /// every signal divided by `replicas` and rounded up: what a
    /// replica counts with while the store is away, when each of them sees
    /// a part of the requests of a client. Nothing goes below one, and the
    /// networks of `identity-change` not below two: one network is what
    /// every subject has.
    pub fn divided(policy: &ir::Behavior, replicas: u32) -> Self {
        let replicas = replicas.max(1);
        let factor = policy.entities.network.map_or(1, u32::from);
        let mut out = Self {
            signals: [const { None }; SIGNALS],
            scores: [const { None }; SCORES],
            network_factor: factor.clamp(1, ir::Behavior::MAX_NETWORK_FACTOR),
            order: policy.order.as_ref().map(Order::new),
            ranks: ranks(&policy.routes),
        };
        for signal in &policy.signals {
            if let Some(slot) = out.signals.get_mut(signal.id as usize) {
                *slot = Some(Signal {
                    width: ticks(signal.window_ticks / window::BUCKETS as u32),
                    span: ticks(signal.window_ticks),
                    min: u32::from(signal.min_samples).div_ceil(replicas).max(1),
                    distinct: signal.distinct.map_or(0, |distinct| {
                        // One replica counts with what the policy says.
                        if replicas == 1 {
                            return distinct;
                        }
                        // One network is what every subject has, and one
                        // route what every client asks for.
                        let least = match signal.id {
                            ir::BehaviorSignalId::IdentityChange
                            | ir::BehaviorSignalId::RouteSweep => 2,
                            _ => 1,
                        };
                        // At most the `u16` that it was.
                        (u32::from(distinct).div_ceil(replicas) as u16).max(least.min(distinct))
                    }),
                    weight: u32::from(signal.weight).min(ir::Behavior::MAX_WEIGHT),
                });
            }
        }
        for score in &policy.scores {
            if let Some(slot) = out.scores.get_mut(score.id as usize) {
                let stages = score.stages.len().min(ir::Behavior::MAX_STAGES);
                *slot = Some((
                    ticks(score.half_life_ticks),
                    score.stages[..stages].to_vec(),
                ));
            }
        }
        out
    }

    /// The reason code of stage `level` of a score, for a level above zero.
    pub fn reason(&self, score: usize, level: u8) -> Option<&ReasonCode> {
        let (_, stages) = self.scores.get(score)?.as_ref()?;
        Some(&stages.get(usize::from(level).checked_sub(1)?)?.reason)
    }

    /// Counts one observation of the address `key` in its shard and says
    /// what it did. It never fails and never waits.
    pub fn observe(&self, shard: &mut Shard, key: Hashed, seen: &Observation) -> Verdict {
        self.observe_as(shard, key, seen, ir::BehaviorEntity::Ip)
    }

    /// As [`Analyzer::observe`] for the cell of any kind of client. The cell of a network needs the samples of one address times
    /// the factor of the policy, and only the cell of a subject counts the
    /// networks of its requests.
    pub fn observe_as(
        &self,
        shard: &mut Shard,
        key: Hashed,
        seen: &Observation,
        entity: ir::BehaviorEntity,
    ) -> Verdict {
        let refused = shard.stats().refused;
        let mut verdict = shard.observe(key, seen.now, |cell| self.update(cell, seen, entity));
        verdict.refused = shard.stats().refused != refused;
        verdict
    }

    /// As [`Analyzer::observe_as`] on a cell that the caller keeps, without
    /// a table: for a replay over a history, where nothing pushes a cell
    /// out. The caller drops a cell that was idle for too long, as a table
    /// does.
    pub fn observe_cell(
        &self,
        cell: &mut Cell,
        seen: &Observation,
        entity: ir::BehaviorEntity,
    ) -> Verdict {
        cell.touch(seen.now);
        self.update(cell, seen, entity)
    }

    fn update(&self, cell: &mut Cell, seen: &Observation, entity: ir::BehaviorEntity) -> Verdict {
        let now = cell.touched();
        let previous = cell.levels.map(|level| level.level);
        let failed = seen.login == Some(Login::Failure);
        let [
            burst,
            stuffing,
            enumeration,
            walk,
            probing,
            spread,
            change,
            astray,
            sweep,
            input,
            access,
            naming,
        ] = &self.signals;
        let scale = match entity {
            ir::BehaviorEntity::Network => self.network_factor,
            _ => 1,
        };
        // Only a subject has networks to count: an address has one.
        let network = match entity {
            ir::BehaviorEntity::Subject => seen.network.as_ref(),
            _ => None,
        };
        let object = seen.object.as_ref();
        let numbered = object.and_then(|object| object.number.map(|n| (n, object.route)));
        // A step: the number is one above or one below the number before,
        // on the same route. The first number of a cell is no step.
        let step = numbered.is_some_and(|(number, route)| {
            let last = (u64::from(cell.last_id[0]) << 32) | u64::from(cell.last_id[1]);
            cell.last_route == route.saturating_add(1)
                && (number.checked_sub(1) == Some(last) || number.checked_add(1) == Some(last))
        });
        let denied = object.is_some_and(|object| object.denied);
        // The order of the routes: the place of the request, the trail of
        // the client and whether the request is out of order after it. A
        // network has no order, because the visits of its clients are
        // mixed. A trail that is older than the gap, or that belongs to
        // another list of routes, is no trail.
        let hop = match (entity, &self.order, seen.route, astray) {
            (ir::BehaviorEntity::Network, ..) => None,
            (_, Some(order), Some(route), Some(_)) => order.place(route).map(|to| {
                let kept =
                    cell.trail_mark == order.mark && now.saturating_sub(cell.trail_at) <= order.gap;
                let trail = if kept { cell.trail } else { [0; TRAIL] };
                (order.mark, to, trail, !order.usual(trail, to))
            }),
            _ => None,
        };
        let stray = hop.is_some_and(|(.., out)| out);
        // Exploration. The bit of a route is its rank among the
        // routes that the block counts. A network has no sweep: its
        // clients together ask for every route.
        let explored = &seen.explored;
        let rank = seen
            .route
            .and_then(|route| self.ranks.get(usize::from(route))?.checked_sub(1));
        let visit = match entity {
            ir::BehaviorEntity::Network => None,
            _ => rank,
        };
        let refusal = rank.filter(|_| explored.input);
        let names = explored.names.bits();

        // A sample that opens a new bucket of its window ends the cooldown.
        let fresh = |window: &Window, signal: &Signal| window.newest() < now / signal.width;
        if let (Some(signal), true) = (burst, failed)
            && fresh(&cell.failures, signal)
        {
            cell.fired[0] = 0;
        }
        if let (Some(signal), true) = (stuffing, failed)
            && fresh(&cell.stuffing, signal)
        {
            cell.fired[1] = 0;
        }
        if let (Some(signal), true) = (enumeration, seen.not_found.is_some())
            && fresh(&cell.not_found, signal)
        {
            cell.fired[2] = 0;
        }
        if let (Some(signal), true) = (walk, step)
            && fresh(&cell.steps, signal)
        {
            cell.fired[3] = 0;
        }
        if let (Some(signal), true) = (probing, denied)
            && fresh(&cell.denied, signal)
        {
            cell.fired[4] = 0;
        }
        if let (Some(signal), true) = (spread, object.is_some())
            && fresh(&cell.objects, signal)
        {
            cell.fired[5] = 0;
        }
        if let (Some(signal), true) = (change, network.is_some())
            && fresh(&cell.sightings, signal)
        {
            cell.fired[6] = 0;
        }
        if let (Some(signal), true) = (astray, stray)
            && fresh(&cell.strays, signal)
        {
            cell.fired[7] = 0;
        }
        if let (Some(signal), true) = (sweep, visit.is_some())
            && fresh(&cell.visits, signal)
        {
            cell.fired[8] = 0;
        }
        if let (Some(signal), true) = (input, refusal.is_some())
            && fresh(&cell.refusals, signal)
        {
            cell.fired[9] = 0;
        }
        if let (Some(signal), true) = (access, explored.forbidden.is_some())
            && fresh(&cell.forbidden, signal)
        {
            cell.fired[10] = 0;
        }
        if let (Some(signal), false) = (naming, names.is_empty())
            && fresh(&cell.names, signal)
        {
            cell.fired[11] = 0;
        }

        // Count, and note which signals got a sample.
        if let Some(signal) = burst {
            match seen.login {
                Some(Login::Failure) => cell.failures.add(now, signal.width, 1),
                Some(Login::Success) => cell.successes.add(now, signal.width, 1),
                None => {}
            }
        }
        if let (Some(signal), true) = (stuffing, failed) {
            cell.stuffing.add(now, signal.width, 1);
            if let Some(account) = &seen.account {
                cell.accounts.insert(now, signal.span, account);
            }
        }
        if let (Some(signal), Some(path)) = (enumeration, &seen.not_found) {
            cell.not_found.add(now, signal.width, 1);
            cell.paths.insert(now, signal.span, path);
        }
        if let (Some(signal), Some((number, route))) = (walk, numbered) {
            cell.numbered.add(now, signal.width, 1);
            if step {
                cell.steps.add(now, signal.width, 1);
            }
            cell.last_id = [(number >> 32) as u32, number as u32];
            cell.last_route = route.saturating_add(1);
        }
        if let (Some(signal), Some(object), true) = (probing, object, denied) {
            cell.denied.add(now, signal.width, 1);
            cell.denied_ids.insert(now, signal.span, &object.id);
        }
        if let (Some(signal), Some(object)) = (spread, object) {
            cell.objects.add(now, signal.width, 1);
            cell.object_ids.insert(now, signal.span, &object.id);
        }
        if let (Some(signal), Some(network)) = (change, network) {
            cell.sightings.add(now, signal.width, 1);
            cell.networks.insert(now, signal.span, network);
        }
        if let (Some(signal), Some((mark, to, trail, out))) = (astray, hop) {
            cell.hops.add(now, signal.width, 1);
            if out {
                cell.strays.add(now, signal.width, 1);
            }
            // The trail holds different routes: the route of this request
            // goes to its front, and a route that was there already is not
            // there twice. A request out of order joins it too, so that a
            // client that came in by a link is in order from there on.
            let newest = to + 1;
            let mut next = [0u8; TRAIL];
            next[0] = newest;
            let older = trail
                .into_iter()
                .filter(|from| *from != 0 && *from != newest);
            for (slot, from) in next[1..].iter_mut().zip(older) {
                *slot = from;
            }
            (cell.trail, cell.trail_at, cell.trail_mark) = (next, now, mark);
        }
        if let (Some(signal), Some(rank)) = (sweep, visit) {
            cell.visits.add(now, signal.width, 1);
            cell.visited.insert_bit(now, signal.span, rank);
        }
        if let (Some(signal), Some(rank)) = (input, refusal) {
            cell.refusals.add(now, signal.width, 1);
            cell.refused_on.insert_bit(now, signal.span, rank);
        }
        if let (Some(signal), Some(path)) = (access, &explored.forbidden) {
            cell.forbidden.add(now, signal.width, 1);
            cell.forbidden_paths.insert(now, signal.span, path);
        }
        if let (Some(signal), false) = (naming, names.is_empty()) {
            // At most 16 names.
            cell.names.add(now, signal.width, names.len() as u16);
            for bit in names {
                cell.name_set.insert_bit(now, signal.span, *bit);
            }
        }
        let sampled = [
            failed,
            failed,
            seen.not_found.is_some(),
            step,
            denied,
            object.is_some(),
            network.is_some(),
            stray,
            visit.is_some(),
            refusal.is_some(),
            explored.forbidden.is_some(),
            !names.is_empty(),
        ];

        // The samples of each signal and whether its test holds. A network
        // needs `scale` times the distinct values of one address, up to the
        // most that a set can count.
        let distinct = |signal: &Signal| {
            let scaled = u32::from(signal.distinct).saturating_mul(scale);
            scaled.min(u32::from(crate::distinct::MAX_THRESHOLD)) as u16
        };
        let many = |set: &DistinctSet, signal: &Signal| match set.estimate(now, signal.span) {
            Estimate::Count(count) => count >= distinct(signal),
            Estimate::Saturated => true,
        };
        // Routes are counted exactly, one bit each, and a policy has no
        // more of them for a network than for an address.
        let routes = |set: &DistinctSet, signal: &Signal| {
            set.bits(now, signal.span) >= u32::from(signal.distinct)
        };
        let tests = [
            burst.as_ref().map(|signal| {
                let failures = cell.failures.sum(now, signal.width);
                let successes = cell.successes.sum(now, signal.width);
                (failures, failures >= 4 * successes)
            }),
            (stuffing.as_ref()).map(|signal| {
                let failures = cell.stuffing.sum(now, signal.width);
                (failures, many(&cell.accounts, signal))
            }),
            (enumeration.as_ref()).map(|signal| {
                let answers = cell.not_found.sum(now, signal.width);
                (answers, many(&cell.paths, signal))
            }),
            // The steps are at least three quarters of the requests with a
            // number, so a client that asks for its own objects in no order
            // and hits a neighbour now and then does not fire.
            walk.as_ref().map(|signal| {
                let steps = cell.steps.sum(now, signal.width);
                let all = cell.numbered.sum(now, signal.width);
                (steps, u64::from(steps) * 4 >= u64::from(all) * 3)
            }),
            probing.as_ref().map(|signal| {
                let answers = cell.denied.sum(now, signal.width);
                (answers, many(&cell.denied_ids, signal))
            }),
            spread.as_ref().map(|signal| {
                let requests = cell.objects.sum(now, signal.width);
                (requests, many(&cell.object_ids, signal))
            }),
            // The samples are the networks themselves: a subject that sends
            // a thousand requests from one network has one.
            change
                .as_ref()
                .map(|signal| match cell.networks.estimate(now, signal.span) {
                    Estimate::Count(count) => (u32::from(count), count >= signal.distinct),
                    Estimate::Saturated => (u32::from(crate::distinct::LIMIT), true),
                }),
            // The requests out of order are at least half of the requests
            // on a route of the order, so a person who jumps now and then
            // between many ordinary steps does not fire.
            astray.as_ref().map(|signal| {
                let strays = cell.strays.sum(now, signal.width);
                let all = cell.hops.sum(now, signal.width);
                (strays, u64::from(strays) * 2 >= u64::from(all))
            }),
            sweep.as_ref().map(|signal| {
                let requests = cell.visits.sum(now, signal.width);
                (requests, routes(&cell.visited, signal))
            }),
            input.as_ref().map(|signal| {
                let answers = cell.refusals.sum(now, signal.width);
                (answers, routes(&cell.refused_on, signal))
            }),
            access.as_ref().map(|signal| {
                let answers = cell.forbidden.sum(now, signal.width);
                (answers, many(&cell.forbidden_paths, signal))
            }),
            naming.as_ref().map(|signal| {
                let seen = cell.names.sum(now, signal.width);
                (seen, many(&cell.name_set, signal))
            }),
        ];

        let mut verdict = Verdict {
            previous,
            hop: hop.map(|(.., out)| !out),
            ..Verdict::default()
        };
        for (index, sampled) in sampled.into_iter().enumerate() {
            if sampled && self.signals[index].is_some() {
                verdict.sampled |= 1 << index;
            }
        }
        let mut added = [0u16; SCORES];
        for (index, id) in ir::BehaviorSignalId::ALL.into_iter().enumerate() {
            let (Some(signal), Some((samples, true)), true) =
                (&self.signals[index], tests[index], sampled[index])
            else {
                continue;
            };
            // Cold start, and one contribution per bucket of the window.
            let min = signal.min.saturating_mul(scale);
            if samples < min || cell.fired[index] != 0 {
                continue;
            }
            cell.fired[index] = 1;
            let confidence = match samples / min {
                0 | 1 => 50,
                2 | 3 => 75,
                _ => 100,
            };
            // At most 100.
            let contribution = (signal.weight * confidence / 100) as u8;
            verdict.fired[index] = Some(Fired {
                contribution,
                confidence: confidence as u8,
                samples,
            });
            for score in id.scores() {
                added[*score as usize] += u16::from(contribution);
            }
        }

        for (index, plan) in self.scores.iter().enumerate() {
            let Some((half_life, stages)) = plan else {
                continue;
            };
            let elapsed = now.saturating_sub(cell.decayed[index]);
            let (score, used) = cell.scores[index].decay(elapsed, *half_life);
            cell.decayed[index] = cell.decayed[index].saturating_add(used);
            let mut score = score.add(added[index]);

            let level = &mut cell.levels[index];
            // A new policy can have fewer stages than the cell remembers.
            let mut at = usize::from(level.level).min(stages.len());
            let before = at;
            if at > 0 && now >= level.until {
                // The stage has lasted its longest: one down, whatever the score.
                score = Score::new(score.get().min(stages[at - 1].leave));
                at -= 1;
            }
            while at > 0 && score.get() <= stages[at - 1].leave {
                at -= 1;
            }
            while at < stages.len() && score.get() >= stages[at].enter.max(1) {
                at += 1;
            }
            if at != before || usize::from(level.level) != before {
                (level.entered, level.until) = (now, now.saturating_add(MAX_HOLD));
            }
            // At most 4.
            level.level = at as u8;
            cell.scores[index] = score;
            verdict.scores[index] = score.get();
            verdict.levels[index] = level.level;
        }
        verdict
    }
}

#[cfg(test)]
mod tests;
