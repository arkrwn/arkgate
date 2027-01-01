#![no_main]

// Arbitrary policies and arbitrary observations of a few entities of each
// kind: addresses, networks and subjects. Nothing panics, every bound of a
// verdict holds, a signal fires once per bucket, a network needs its factor
// times the samples of an address, only a subject counts networks, a score
// never rises without a firing, a request is a step of a visit only on a
// route of the order and never for a network, a request is a sample of a
// signal of exploration exactly when it has what the signal counts, and a
// second run of the same observations gives the same verdicts and the same
// cells.

use arkgate_behavior::{
    Analyzer, Cell, Explored, Hashed, Login, Names, Object, Observation, Shard, Verdict,
};
use arkgate_engine::{Mode, ReasonCode, ir};
use libfuzzer_sys::fuzz_target;
use std::num::NonZeroU32;

const ENTITIES: u8 = 6;
/// The bytes of the input that make the policy.
const HEAD: usize = 76;
/// Where the signals after the first eight are, and their switches.
const LATER: usize = 56;
const SIGNALS: usize = ir::BehaviorSignalId::ALL.len();

/// The kind of client of an entity: two of each.
fn kind(entity: u8) -> ir::BehaviorEntity {
    ir::BehaviorEntity::ALL[usize::from(entity % 3)]
}

fn hashed(kind: u8, number: u8) -> Hashed {
    let mut bytes = [kind; 16];
    bytes[8] = number;
    bytes[15] = number.wrapping_mul(37);
    Hashed::from_bytes(bytes)
}

fn policy(head: &[u8]) -> ir::Behavior {
    let byte = |at: usize| head.get(at).copied().unwrap_or(0);
    let mut signals = Vec::new();
    for (index, id) in ir::BehaviorSignalId::ALL.into_iter().enumerate() {
        // The first eight signals are where they were, so that an input
        // of the corpus keeps its meaning.
        let (at, on) = match index {
            0..8 => (1 + index * 4, byte(0) >> index & 1 == 0),
            _ => (LATER + (index - 8) * 4, byte(72) >> (index - 8) & 1 == 0),
        };
        if on {
            signals.push(ir::BehaviorSignal {
                id,
                // From no window at all, which a compiler refuses, to 6,553 seconds.
                window_ticks: u32::from(byte(at)) << (byte(42) >> 4 & 7),
                min_samples: u16::from(byte(at + 1) % 16),
                // The two signals that count steps take no count of values.
                // The signal of a subject counts values and nothing else.
                distinct: (!matches!(index, 0 | 3)).then_some(u16::from(byte(at + 2) % 16)),
                weight: byte(at + 3),
            });
        }
    }
    let mut scores = Vec::new();
    for (index, id) in ir::BehaviorScoreId::ALL.into_iter().enumerate() {
        let at = 33 + index * 3;
        let stage = |n: u16| ir::BehaviorStage {
            enter: n * (1 + u16::from(byte(at + 1))),
            leave: n * u16::from(byte(at + 2)) / 2,
            action: ir::BehaviorAction::Detect,
            reason: ReasonCode::new("BHV_FUZZ").expect("a valid code"),
        };
        scores.push(ir::BehaviorScore {
            id,
            half_life_ticks: u32::from(byte(at)) << 6,
            // Up to 6 stages, of which 4 count.
            stages: (1..=u16::from(byte(at) % 7)).map(stage).collect(),
        });
    }
    let longest = signals.iter().map(|s| s.window_ticks).max().unwrap_or(0);
    ir::Behavior {
        mode: Mode::Shadow,
        on_store_error: ir::BehaviorStoreError::Local,
        on_error: ir::BehaviorError::Allow,
        signals,
        scores,
        idle_ticks: longest.saturating_mul(2),
        // Any factor, also the ones that a compiler refuses, and none.
        entities: ir::BehaviorEntities {
            ip: true,
            network: (byte(42) & 1 == 0).then_some(byte(42) >> 1 & 7),
            subject: true,
        },
        order: (byte(43) & 1 == 0).then(|| order(&head[head.len().min(43)..])),
        global: false,
        // Up to 13 routes that the block counts, from the first of the
        // policy or from a later one, and also more than the routes that
        // an observation names.
        routes: (u16::from(byte(73) >> 4 & 3)..u16::from(byte(73) % 14)).collect(),
    }
}

/// An order of up to 8 routes, also one that a compiler refuses: places
/// that no route has, more or fewer rows than routes, routes that are not
/// in order, no gap and no mark.
fn order(bytes: &[u8]) -> ir::BehaviorOrder {
    let byte = |at: usize| bytes.get(at).copied().unwrap_or(0);
    let routes = u16::from(byte(0) >> 1 & 15) % 9;
    let from = u16::from(byte(1) & 3);
    let mut routes: Vec<u16> = (from..from + routes).collect();
    if byte(1) >> 2 & 7 == 7 {
        routes.reverse();
    }
    let rows = match byte(1) >> 5 {
        0 => 0,
        1 => 70,
        _ => routes.len(),
    };
    ir::BehaviorOrder {
        gap_ticks: u32::from(byte(2)) << (byte(0) >> 5),
        routes,
        first: u64::from(byte(3)) | u64::from(byte(12) & 1) << 63,
        after: (0..rows).map(|at| u64::from(byte(4 + at % 8))).collect(),
        mark: u16::from(byte(12) >> 1),
    }
}

/// The observations of `steps` as (entity, observation).
fn observations(steps: &[u8]) -> Vec<(u8, Observation)> {
    let mut now = 0u32;
    let mut out = Vec::new();
    for step in steps.chunks_exact(4) {
        let [who, value, time, jump] = [step[0], step[1], step[2], step[3]];
        // Small steps mostly, a jump of any size, or a tick from the past.
        let tick = match time % 16 {
            0 => {
                now = now.saturating_add(u32::from_le_bytes([who, value, time, jump]));
                now
            }
            1 => now.saturating_sub(u32::from(jump) << 4),
            _ => {
                now = now.saturating_add(u32::from(time >> 4) << (jump % 8));
                now
            }
        };
        let seen = Observation {
            now: tick,
            login: [Some(Login::Failure), Some(Login::Success), None, None]
                [usize::from(who >> 4 & 3)],
            account: (who >> 6 & 1 == 0).then(|| hashed(2, value % 24)),
            not_found: (who >> 4 & 3 == 2).then(|| hashed(3, value % 40)),
            // An object of one of two routes: a small number, so that steps
            // of one happen, the largest one, or an ID that is no number.
            object: (who >> 7 == 1).then(|| Object {
                id: hashed(4, value % 40),
                number: match jump & 3 {
                    0 => None,
                    1 => Some(u64::MAX - u64::from(value % 2)),
                    _ => Some(u64::from(value % 12)),
                },
                route: u16::from(jump >> 2 & 1),
                denied: jump >> 3 & 1 == 1,
            }),
            // One of a few networks, which only the cell of a subject counts.
            network: (jump >> 4 & 1 == 1).then(|| hashed(5, value % 24)),
            // One of a few routes, of which some have a place in an order.
            route: (jump >> 5 & 1 == 1).then(|| u16::from(value % 12)),
            // What the signals of exploration count: a refusal of what
            // was sent, a path that was forbidden, and up to four names.
            explored: Explored {
                input: jump >> 6 & 1 == 1,
                forbidden: (jump >> 7 == 1).then(|| hashed(6, value % 40)),
                names: Names::of(
                    (0..time >> 1 & 7)
                        .take(4)
                        .map(|at| hashed(7, value.wrapping_add(at.wrapping_mul(29)) % 48)),
                ),
            },
        };
        out.push((who % ENTITIES, seen));
    }
    out
}

fn run(policy: &ir::Behavior, seen: &[(u8, Observation)]) -> (Vec<Verdict>, Vec<Option<Cell>>) {
    let analyzer = Analyzer::new(policy);
    let idle = NonZeroU32::new(policy.idle_ticks).unwrap_or(NonZeroU32::MIN);
    let mut shard = Shard::new(64, idle);
    let verdicts = (seen.iter())
        .map(|(entity, seen)| {
            analyzer.observe_as(&mut shard, hashed(1, *entity), seen, kind(*entity))
        })
        .collect();
    shard.check();
    assert_eq!(shard.stats().refused, 0);
    let cells = (0..ENTITIES)
        .map(|entity| shard.get(&hashed(1, entity), u32::MAX).cloned())
        .collect();
    (verdicts, cells)
}

fuzz_target!(|data: &[u8]| {
    let (head, steps) = data.split_at(data.len().min(HEAD));
    let policy = policy(head);
    let seen = observations(steps);
    let (verdicts, cells) = run(&policy, &seen);

    let analyzer = Analyzer::new(&policy);
    let mut clock = 0u32;
    // The bucket of the last firing of each signal, and the last scores.
    let mut last = [[None; SIGNALS]; ENTITIES as usize];
    let factor = policy.entities.network.map_or(1, u32::from);
    let factor = factor.clamp(1, ir::Behavior::MAX_NETWORK_FACTOR);
    let named = policy.signals.iter();
    let named = named.fold(0u16, |bits, signal| bits | 1 << signal.id as usize);
    let mut scores = [[0u16; 3]; ENTITIES as usize];
    for ((entity, seen), verdict) in seen.iter().zip(&verdicts) {
        let who = kind(*entity);
        let entity = usize::from(*entity);
        clock = clock.max(seen.now);
        assert!(!verdict.refused);
        // A request is a sample of signals of the policy only, and a
        // sighting of a network is one for a subject alone.
        assert_eq!(verdict.sampled & !named, 0);
        let sighting = 1 << ir::BehaviorSignalId::IdentityChange as usize;
        if who != ir::BehaviorEntity::Subject || seen.network.is_none() {
            assert_eq!(verdict.sampled & sighting, 0);
        }
        // A step of a visit is a request on a route of the order, counted
        // for an address or a subject while the signal is on, and only a
        // request out of order is a sample of the signal.
        let astray = 1 << ir::BehaviorSignalId::UnusualOrder as usize;
        let placed = (policy.order.as_ref())
            .zip(seen.route)
            .is_some_and(|(order, route)| order.routes.contains(&route));
        if verdict.hop.is_some() {
            assert!(placed && who != ir::BehaviorEntity::Network && named & astray != 0);
        }
        assert_eq!(verdict.sampled & astray != 0, verdict.hop == Some(false));
        // Exploration: a request is a sample of each of the four signals
        // exactly when the policy names the signal and the request has
        // what it counts. A sweep is never of a network.
        let counted = seen.route.is_some_and(|route| policy.routes.contains(&route));
        let explored = [
            (
                ir::BehaviorSignalId::RouteSweep,
                counted && who != ir::BehaviorEntity::Network,
            ),
            (
                ir::BehaviorSignalId::InputProbing,
                counted && seen.explored.input,
            ),
            (
                ir::BehaviorSignalId::AccessProbing,
                seen.explored.forbidden.is_some(),
            ),
            (
                ir::BehaviorSignalId::ParameterProbing,
                !seen.explored.names.is_empty(),
            ),
        ];
        for (id, has) in explored {
            let bit = 1u16 << id as usize;
            assert_eq!(verdict.sampled & bit != 0, has && named & bit != 0, "{id:?}");
        }
        let scale = match who {
            ir::BehaviorEntity::Network => factor,
            _ => 1,
        };
        for signal in &policy.signals {
            let index = signal.id as usize;
            let Some(fired) = verdict.fired[index] else {
                continue;
            };
            assert!(matches!(fired.confidence, 50 | 75 | 100));
            assert!(fired.contribution <= signal.weight.min(100));
            // A firing is at a request that was a sample of its signal.
            assert_ne!(verdict.sampled & 1 << index, 0);
            assert!(fired.samples >= u32::from(signal.min_samples).max(1) * scale);
            let bucket = clock / (signal.window_ticks / 6).max(1);
            assert_ne!(last[entity][index], Some(bucket), "twice in one bucket");
            last[entity][index] = Some(bucket);
        }
        for (index, plan) in policy.scores.iter().enumerate() {
            let (score, level) = (verdict.scores[index], verdict.levels[index]);
            assert!(score <= 1_000);
            assert!(usize::from(level) <= plan.stages.len().min(4));
            assert_eq!(analyzer.reason(index, level).is_some(), level > 0);
            let fed = |s: &ir::BehaviorSignal| {
                s.id.scores().contains(&plan.id) && verdict.fired[s.id as usize].is_some()
            };
            if !policy.signals.iter().any(fed) {
                assert!(
                    score <= scores[entity][index],
                    "a score rose without a firing"
                );
            }
            scores[entity][index] = score;
        }
    }

    assert!((verdicts, cells) == run(&policy, &seen), "two runs differ");
});
