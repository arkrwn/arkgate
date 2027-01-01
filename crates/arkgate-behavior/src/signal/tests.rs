use std::collections::HashSet;

use arkgate_engine::ir;

use super::*;
use crate::distinct::ESTIMATE;
use crate::replay::tests::{block, policy, score, signal};
use crate::{HashKey, TestRng};

fn hashed(tag: u8, number: u64) -> Hashed {
    HashKey::new([9; 32]).hash(tag, &[&number.to_be_bytes()])
}

fn idle(policy: &ir::Behavior) -> NonZeroU32 {
    NonZeroU32::new(policy.idle_ticks).unwrap()
}

fn failure(now: Tick, account: u64) -> Observation {
    Observation {
        now,
        login: Some(Login::Failure),
        account: Some(hashed(TAG_ACCOUNT, account)),
        not_found: None,
        object: None,
        network: None,
        route: None,
        explored: Explored::NONE,
    }
}

#[test]
fn an_observation_is_classified_as_the_adr_says() {
    let node = |role| ir::RouteBehavior {
        role,
        account: None,
        failure_status: vec![401, 403],
        object: None,
    };
    let (login, api) = (node(ir::BehaviorRole::Login), node(ir::BehaviorRole::Api));
    let (account, path) = (hashed(TAG_ACCOUNT, 1), hashed(TAG_PATH, 2));
    let of = |route, status, refused| {
        Observation::of(7, route, status, refused, Some(account), path, true)
    };
    let local = |route, status, refused| {
        Observation::of(7, route, status, refused, Some(account), path, false)
    };
    let plain = Observation {
        now: 7,
        login: None,
        account: None,
        not_found: None,
        object: None,
        network: None,
        route: None,
        explored: Explored::NONE,
    };
    let failed = Observation {
        login: Some(Login::Failure),
        account: Some(account),
        ..plain
    };
    assert_eq!(of(Some(&login), 401, false), failed);
    assert_eq!(of(Some(&login), 403, false), failed);
    let success = Some(Login::Success);
    assert_eq!(
        of(Some(&login), 200, false),
        Observation {
            login: success,
            ..plain
        }
    );
    assert_eq!(of(Some(&login), 399, false).login, success);
    // Another error of a login route is neither. A `400` of the
    // application is input that it refused, and one that the
    // proxy answered itself is not.
    let refused_input = Observation {
        explored: Explored {
            input: true,
            ..Explored::NONE
        },
        ..plain
    };
    assert_eq!(of(Some(&login), 400, false), refused_input);
    assert_eq!(local(Some(&login), 400, false), plain);
    assert_eq!(of(Some(&login), 500, false), plain);
    // No other route has failed logins, and an account is never taken from one.
    assert_eq!(of(Some(&api), 401, false), plain);
    assert_eq!(of(None, 401, false), plain);
    // A local answer of the proxy is no sign-in success or failure.
    for route in [Some(&login), Some(&api), None] {
        for status in [200, 401, 403, 404] {
            let expected = Observation {
                not_found: matches!(status, 404 | 405).then_some(path),
                object: None,
                ..plain
            };
            assert_eq!(local(route, status, false), expected, "{route:?} {status}");
        }
    }
    // A token that the proxy refused fails on any route, without an account.
    let refused = Observation {
        login: Some(Login::Failure),
        ..plain
    };
    assert_eq!(local(Some(&login), 403, true), refused);
    assert_eq!(of(None, 401, true), refused);
    assert_eq!(of(Some(&api), 200, true), refused);
    for status in [404, 405] {
        let missing = Observation {
            not_found: Some(path),
            object: None,
            ..plain
        };
        assert_eq!(of(None, status, false), missing);
        assert_eq!(of(Some(&login), status, false), missing);
    }
    assert_eq!(of(None, 410, false), plain);
    // On a route that names the account, a request without one is no
    // sign-in attempt: a page view is no success and no failure.
    let named = ir::RouteBehavior {
        account: Some(ir::BehaviorAccount {
            pointer: "/username".into(),
            lowercase: false,
        }),
        ..node(ir::BehaviorRole::Login)
    };
    for status in [200, 401] {
        assert_eq!(
            Observation::of(7, Some(&named), status, false, None, path, true),
            plain
        );
    }
    assert_eq!(
        Observation::of(7, Some(&named), 401, false, Some(account), path, true),
        failed
    );
    assert_eq!(
        Observation::of(7, Some(&named), 200, false, Some(account), path, true).login,
        success
    );
    assert_eq!(
        Observation::of(7, Some(&named), 401, true, None, path, true),
        refused
    );
}

#[test]
fn a_table_that_refuses_a_key_says_so_and_keeps_nothing() {
    let policy = block(
        vec![signal(
            ir::BehaviorSignalId::AuthFailureBurst,
            600,
            1,
            None,
            100,
        )],
        vec![score(
            ir::BehaviorScoreId::Auth,
            6_000,
            &[(50, 20, "BHV_SEEN")],
        )],
    );
    let analyzer = Analyzer::new(&policy);
    let mut shard = Shard::new(8, idle(&policy));
    let known = analyzer.observe(&mut shard, hashed(TAG_IP, 1), &failure(0, 1));
    assert!(!known.refused && known.scores[AUTH] == 50 && known.levels[AUTH] == 1);
    shard.lose_free_list();
    for round in 1..=3 {
        let verdict = analyzer.observe(&mut shard, hashed(TAG_IP, 2), &failure(round * 200, 1));
        // The verdict of a new cell each time: nothing adds up.
        assert!(verdict.refused);
        assert_eq!((verdict.scores[AUTH], verdict.levels[AUTH]), (50, 1));
        assert_eq!(shard.stats().refused, u64::from(round));
        assert!(shard.get(&hashed(TAG_IP, 2), round * 200).is_none());
    }
    // An entity that has a cell is still served, and it is not refused.
    let verdict = analyzer.observe(&mut shard, hashed(TAG_IP, 1), &failure(700, 1));
    // 50 after one step of decay is 47, and 50 more.
    assert!(!verdict.refused && verdict.scores[AUTH] == 97);
    assert_eq!(shard.stats().refused, 3);
}

#[test]
fn a_block_that_no_compiler_would_emit_cannot_panic() {
    use ir::BehaviorScoreId::*;
    use ir::BehaviorSignalId::*;
    let stages: Vec<(u16, u16, &str)> = (0..9).map(|i| (i * 10, 2_000, "BHV_X")).collect();
    let policy = block(
        vec![
            signal(AuthFailureBurst, 0, 0, Some(9), 255),
            signal(CredentialStuffing, 5, 0, None, 255),
            signal(Enumeration, u32::MAX, u16::MAX, Some(u16::MAX), 255),
            signal(Enumeration, 1, 1, Some(0), 255),
        ],
        vec![
            score(Auth, 0, &stages),
            score(Bot, u32::MAX, &stages),
            score(Recon, 1, &[]),
        ],
    );
    let analyzer = Analyzer::new(&policy);
    let mut shard = Shard::new(8, NonZeroU32::MIN);
    let mut rng = TestRng(5);
    for _ in 0..5_000 {
        let seen = Observation {
            now: rng.next() as u32,
            login: [None, Some(Login::Failure), Some(Login::Success)][rng.below(3) as usize],
            account: Some(hashed(TAG_ACCOUNT, rng.below(9))),
            not_found: (rng.below(2) == 0).then(|| hashed(TAG_PATH, rng.below(9))),
            object: None,
            network: None,
            route: None,
            explored: Explored::NONE,
        };
        let verdict = analyzer.observe(&mut shard, hashed(TAG_IP, rng.below(20)), &seen);
        assert!(verdict.scores.iter().all(|score| *score <= 1_000));
        assert!(verdict.levels.iter().all(|level| *level <= 4));
        for (score, level) in verdict.levels.into_iter().enumerate() {
            assert_eq!(analyzer.reason(score, level).is_some(), level > 0);
        }
    }
    assert!(analyzer.reason(9, 1).is_none() && analyzer.reason(0, 5).is_none());
}

#[test]
fn no_firing_is_lost_however_many_buckets_lie_between_two() {
    // Buckets of 100 ticks, every failure is a sample, and cells that live
    // long enough to be the same cell at the second firing.
    let mut policy = block(
        vec![signal(
            ir::BehaviorSignalId::AuthFailureBurst,
            600,
            1,
            None,
            100,
        )],
        vec![score(ir::BehaviorScoreId::Auth, 864_000, &[])],
    );
    policy.idle_ticks = 1_000_000;
    let analyzer = Analyzer::new(&policy);
    for (entity, buckets) in [1u32, 2, 6, 254, 255, 256, 510, 65_536]
        .into_iter()
        .enumerate()
    {
        // A shard of its own, so that its clock starts at zero.
        let mut shard = Shard::new(64, idle(&policy));
        let key = hashed(TAG_IP, entity as u64);
        let fired = |shard: &mut Shard, tick: Tick| {
            analyzer.observe(shard, key, &failure(tick, 1)).fired[0].is_some()
        };
        let later = buckets * 100;
        assert!(fired(&mut shard, later - 100 * buckets), "{buckets}");
        // Once per bucket, and again in the bucket that many later.
        assert!(!fired(&mut shard, later - 100 * buckets + 99), "{buckets}");
        assert!(fired(&mut shard, later), "{buckets}");
        assert!(!fired(&mut shard, later + 99), "{buckets}");
        assert!(fired(&mut shard, later + 100), "{buckets}");
        // The cell was the same one throughout: its score added up.
        assert!(
            shard.get(&key, later).unwrap().scores[AUTH].get() > 100,
            "{buckets}"
        );
    }
}

/// The reference: every sample of an entity in a list, counted again from
/// the start at each observation. Windows and scores are exact. A distinct
/// count is exact here and an estimate there, see `settle`.
#[derive(Default)]
struct Entity {
    touched: Tick,
    pin: Tick,
    /// (tick, signal, value)
    samples: Vec<(Tick, usize, u64)>,
    successes: Vec<Tick>,
    scores: [u16; SCORES],
    decayed: [Tick; SCORES],
    levels: [(u8, Tick); SCORES],
    fired: [Option<u32>; SIGNALS],
}

struct Reference<'a> {
    policy: &'a ir::Behavior,
    clock: Tick,
    entities: Vec<Option<Entity>>,
    /// The times a distinct count was at its threshold and the set said no,
    /// or under it and the set said yes.
    astray: u32,
    decided: u32,
}

impl<'a> Reference<'a> {
    fn signal(&self, index: usize) -> Option<&'a ir::BehaviorSignal> {
        self.policy.signals.iter().find(|s| s.id as usize == index)
    }

    /// What the verdict must be, given what the real one says about the
    /// distinct sets where the exact count does not settle it.
    fn observe(
        &mut self,
        entity: usize,
        kind: u64,
        value: u64,
        tick: Tick,
        real: &Verdict,
    ) -> Verdict {
        self.clock = self.clock.max(tick);
        let now = self.clock;
        let idle = self.policy.idle_ticks;
        let slot = &mut self.entities[entity];
        if slot
            .as_ref()
            .is_some_and(|e| e.pin <= now && now - e.touched >= idle)
        {
            *slot = None;
        }
        let mut e = slot.take().unwrap_or_else(|| Entity {
            decayed: [now; SCORES],
            ..Entity::default()
        });
        e.touched = now;
        let mut sampled = [false; SIGNALS];
        match kind {
            0 => {
                for index in [0, 1] {
                    if self.signal(index).is_some() {
                        e.samples.push((now, index, value));
                    }
                    sampled[index] = true;
                }
            }
            1 if self.signal(0).is_some() => e.successes.push(now),
            2 if self.signal(2).is_some() => e.samples.push((now, 2, value)),
            _ => {}
        }
        sampled[2] = kind == 2;

        let previous = e.levels.map(|(level, _)| level);
        let mut verdict = Verdict {
            previous,
            ..Verdict::default()
        };
        for (index, sampled) in sampled.into_iter().enumerate() {
            if sampled && self.signal(index).is_some() {
                verdict.sampled |= 1 << index;
            }
        }
        let mut added = [0u16; SCORES];
        for index in 0..SIGNALS {
            let Some(signal) = self.signal(index) else {
                continue;
            };
            let width = signal.window_ticks / 6;
            let inside = |tick: Tick| now / width - tick / width <= 5;
            let mine = e.samples.iter().filter(|(_, signal, _)| *signal == index);
            let samples = mine.clone().filter(|(tick, ..)| inside(*tick)).count() as u32;
            let generation = now / signal.window_ticks;
            let recent = mine.filter(|(tick, ..)| generation - tick / signal.window_ticks <= 1);
            let distinct = recent
                .map(|(.., value)| *value)
                .collect::<HashSet<u64>>()
                .len();
            let bucket = now / width;
            if !sampled[index]
                || samples < u32::from(signal.min_samples)
                || e.fired[index] == Some(bucket)
            {
                continue;
            }
            let holds = match signal.distinct {
                None => {
                    let successes = e.successes.iter().filter(|tick| inside(**tick)).count() as u32;
                    samples >= 4 * successes
                }
                Some(threshold) => {
                    let said = real.fired[index].is_some();
                    // A set never reads above the table entry of its count.
                    assert!(
                        !said || ESTIMATE[distinct.min(128)] >= threshold,
                        "{distinct}"
                    );
                    self.decided += 1;
                    self.astray += u32::from(said != (distinct >= usize::from(threshold)));
                    said
                }
            };
            if !holds {
                continue;
            }
            e.fired[index] = Some(bucket);
            let confidence = match samples {
                n if n < 2 * u32::from(signal.min_samples) => 50,
                n if n < 4 * u32::from(signal.min_samples) => 75,
                _ => 100,
            };
            let contribution = (u32::from(signal.weight) * confidence / 100) as u8;
            verdict.fired[index] = Some(Fired {
                contribution,
                confidence: confidence as u8,
                samples,
            });
            for score in signal.id.scores() {
                added[*score as usize] += u16::from(contribution);
            }
        }

        e.pin = 0;
        for plan in &self.policy.scores {
            let index = plan.id as usize;
            let half_life = NonZeroU32::new(plan.half_life_ticks).unwrap();
            let (decayed, used) =
                Score::new(e.scores[index]).decay(now - e.decayed[index], half_life);
            e.decayed[index] += used;
            let mut value = decayed.add(added[index]).get();
            let (mut stage, until) = e.levels[index];
            let was = stage;
            if stage > 0 && now >= until {
                value = value.min(plan.stages[usize::from(stage) - 1].leave);
                stage -= 1;
            }
            while stage > 0 && value <= plan.stages[usize::from(stage) - 1].leave {
                stage -= 1;
            }
            while let Some(next) = plan.stages.get(usize::from(stage))
                && value >= next.enter
            {
                stage += 1;
            }
            let until = if stage == was {
                until
            } else {
                now.saturating_add(MAX_HOLD)
            };
            e.levels[index] = (stage, until);
            e.scores[index] = value;
            (verdict.scores[index], verdict.levels[index]) = (value, stage);
            if stage > 0 && until > now {
                e.pin = e.pin.max(until);
            }
        }
        self.entities[entity] = Some(e);
        verdict
    }
}

fn random_policy(rng: &mut TestRng) -> ir::Behavior {
    let window = |rng: &mut TestRng| [60, 300, 600, 3_000][rng.below(4) as usize];
    let mut signals = Vec::new();
    for id in ir::BehaviorSignalId::ALL {
        if rng.below(4) > 0 || (signals.is_empty() && id == ir::BehaviorSignalId::Enumeration) {
            let distinct =
                (id != ir::BehaviorSignalId::AuthFailureBurst).then(|| 1 + rng.below(8) as u16);
            let (min, weight) = (1 + rng.below(8) as u16, rng.below(101) as u8);
            signals.push(signal(id, window(rng), min, distinct, weight));
        }
    }
    let mut scores = Vec::new();
    for id in ir::BehaviorScoreId::ALL {
        if signals.iter().any(|s| s.id.scores().contains(&id)) {
            let mut stages = Vec::new();
            let mut enter = 0;
            for _ in 0..rng.below(5) {
                enter += 2 + rng.below(250) as u16;
                stages.push((enter, rng.below(u64::from(enter / 2) + 1) as u16, "BHV_T"));
            }
            let half_life = [600, 1_600, 6_000, 864_000][rng.below(4) as usize];
            scores.push(score(id, half_life, &stages));
        }
    }
    block(signals, scores)
}

/// Random policies and random observations of a few entities: the verdict
/// is the one of the reference, exactly, and where a distinct set decides,
/// it is rarely on the other side of the exact count.
#[test]
fn the_verdicts_are_those_of_the_reference() {
    let mut rng = TestRng(51);
    let (mut fired, mut staged, mut astray, mut decided) = (0u32, 0u32, 0, 0);
    for round in 0..300 {
        let policy = random_policy(&mut rng);
        let analyzer = Analyzer::new(&policy);
        let mut shard = Shard::new(64, idle(&policy));
        let mut reference = Reference {
            policy: &policy,
            clock: 0,
            entities: (0..6).map(|_| None).collect(),
            astray: 0,
            decided: 0,
        };
        let mut now = 0u32;
        for step in 0..400 {
            let tick = match rng.below(200) {
                0..=3 => now.saturating_sub(rng.below(5_000) as u32),
                4 => {
                    now += rng.below(100_000) as u32;
                    now
                }
                5..=24 => {
                    now += rng.below(700) as u32;
                    now
                }
                _ => {
                    now += rng.below(12) as u32;
                    now
                }
            };
            let (entity, kind, value) = (rng.below(6), rng.below(4), rng.below(14));
            let seen = Observation {
                now: tick,
                login: [Some(Login::Failure), Some(Login::Success), None, None][kind as usize],
                account: (kind == 0).then(|| hashed(TAG_ACCOUNT, value)),
                not_found: (kind == 2).then(|| hashed(TAG_PATH, value)),
                object: None,
                network: None,
                route: None,
                explored: Explored::NONE,
            };
            let real = analyzer.observe(&mut shard, hashed(TAG_IP, entity), &seen);
            let expected = reference.observe(entity as usize, kind, value, tick, &real);
            assert_eq!(real, expected, "round {round} step {step} {policy:?}");
            assert!(!real.refused && real.scores.iter().all(|score| *score <= 1_000));
            for plan in &policy.scores {
                assert!(usize::from(real.levels[plan.id as usize]) <= plan.stages.len());
            }
            fired += real.fired.iter().flatten().count() as u32;
            staged += u32::from(real.levels.iter().any(|level| *level > 0));
        }
        shard.check();
        astray += reference.astray;
        decided += reference.decided;
    }
    // The test saw firings and stages, and the sets were right about 19 in 20.
    assert!(fired > 4_000 && staged > 4_000, "{fired} {staged}");
    assert!(
        decided > 2_000 && astray * 20 < decided,
        "{astray} of {decided}"
    );
}

#[test]
fn the_same_observations_give_the_same_cells() {
    let policy = policy();
    let analyzer = Analyzer::new(&policy);
    let run = || {
        let mut rng = TestRng(77);
        let mut shard = Shard::new(64, idle(&policy));
        let mut verdicts = Vec::new();
        for step in 0..3_000u32 {
            let key = hashed(TAG_IP, rng.below(20));
            let seen = match rng.below(3) {
                0 => failure(step * 7, rng.below(30)),
                1 => Observation::of(
                    step * 7,
                    None,
                    404,
                    false,
                    None,
                    hashed(TAG_PATH, rng.below(90)),
                    true,
                ),
                _ => Observation::of(step * 7, None, 200, false, None, hashed(TAG_PATH, 0), true),
            };
            verdicts.push(analyzer.observe(&mut shard, key, &seen));
        }
        let cells: Vec<_> = (0..20)
            .map(|n| shard.get(&hashed(TAG_IP, n), 21_000).cloned())
            .collect();
        (verdicts, cells, shard.stats())
    };
    let (first, second) = (run(), run());
    assert!(first == second);
    // More entities than cells: some were pushed out, and none was refused.
    assert!(first.2.evicted > 0 && first.2.refused == 0);
    assert!(
        first
            .0
            .iter()
            .any(|verdict| verdict.fired != [None; SIGNALS])
    );
}

/// The three object signals with the defaults.
fn objects() -> ir::Behavior {
    use ir::BehaviorScoreId::{Bot, Recon};
    use ir::BehaviorSignalId::{ObjectProbing, ObjectSpread, SequentialId};
    block(
        vec![
            signal(SequentialId, 3_000, 8, None, 60),
            signal(ObjectProbing, 3_000, 20, Some(10), 50),
            signal(ObjectSpread, 3_000, 50, Some(40), 40),
        ],
        vec![score(Bot, 6_000, &[]), score(Recon, 6_000, &[])],
    )
}

/// A request for the object with the number `id` on route `route`.
fn asked(now: Tick, id: u64, route: u16, status: u16) -> Observation {
    let object = hashed(TAG_OBJECT, (u64::from(route) << 48) | id);
    Observation::of(now, None, status, false, None, hashed(TAG_PATH, 0), true).with_object(
        object,
        Some(id),
        route,
        status,
        true,
    )
}

/// A request for an object whose ID is no number.
fn named(now: Tick, id: u64, status: u16) -> Observation {
    Observation::of(now, None, status, false, None, hashed(TAG_PATH, 0), true).with_object(
        hashed(TAG_OBJECT, id),
        None,
        0,
        status,
        true,
    )
}

const WALK: usize = ir::BehaviorSignalId::SequentialId as usize;
const PROBING: usize = ir::BehaviorSignalId::ObjectProbing as usize;
const SPREAD: usize = ir::BehaviorSignalId::ObjectSpread as usize;

#[test]
fn a_walk_over_numbers_fires_sequential_id_up_and_down() {
    let policy = objects();
    let analyzer = Analyzer::new(&policy);
    for ids in [
        (100..=108).collect::<Vec<u64>>(),
        (100..=108).rev().collect(),
    ] {
        let mut shard = Shard::new(16, idle(&policy));
        let mut fired = Vec::new();
        for (at, id) in ids.into_iter().enumerate() {
            let seen = asked(at as Tick, id, 0, 200);
            let verdict = analyzer.observe(&mut shard, hashed(TAG_IP, 1), &seen);
            fired.push(verdict.fired[WALK]);
            assert_eq!(verdict.fired[PROBING], None);
            assert_eq!(verdict.fired[SPREAD], None);
        }
        // The first number is no step, so the ninth request is the eighth.
        assert!(fired[..8].iter().all(Option::is_none), "{fired:?}");
        assert_eq!(
            fired[8],
            Some(Fired {
                contribution: 30,
                confidence: 50,
                samples: 8
            })
        );
    }
}

#[test]
fn numbers_in_no_order_and_on_two_routes_are_no_walk() {
    let policy = objects();
    let analyzer = Analyzer::new(&policy);
    let key = hashed(TAG_IP, 1);

    // The own objects of a client, in no order.
    let mut shard = Shard::new(16, idle(&policy));
    for at in 0..40u64 {
        let seen = asked(at as Tick, at * 7 % 31 * 5, 0, 200);
        assert_eq!(analyzer.observe(&mut shard, key, &seen).fired[WALK], None);
    }
    // Eight steps among them are under three quarters.
    for (at, id) in (500..=508u64).enumerate() {
        let seen = asked(40 + at as Tick, id, 0, 200);
        assert_eq!(analyzer.observe(&mut shard, key, &seen).fired[WALK], None);
    }

    // The next number on another route is no step.
    let mut shard = Shard::new(16, idle(&policy));
    for (at, id) in (1..=20u64).enumerate() {
        let seen = asked(at as Tick, id, (at % 2) as u16, 200);
        assert_eq!(analyzer.observe(&mut shard, key, &seen).fired[WALK], None);
    }

    // The largest number has no next one, and nothing overflows.
    let mut shard = Shard::new(16, idle(&policy));
    for id in [u64::MAX, 0, u64::MAX, 0] {
        let seen = asked(0, id, 0, 200);
        assert_eq!(analyzer.observe(&mut shard, key, &seen).fired[WALK], None);
    }
}

#[test]
fn refused_and_missing_objects_over_many_ids_fire_object_probing() {
    let policy = objects();
    let analyzer = Analyzer::new(&policy);
    let key = hashed(TAG_IP, 1);

    let mut shard = Shard::new(16, idle(&policy));
    let mut fired = Vec::new();
    for at in 0..20u64 {
        let status = [401, 403, 404][(at % 3) as usize];
        let seen = named(at as Tick, 1_000 + at, status);
        fired.push(analyzer.observe(&mut shard, key, &seen).fired[PROBING]);
    }
    assert!(fired[..19].iter().all(Option::is_none), "{fired:?}");
    assert_eq!(
        fired[19].map(|f| (f.samples, f.contribution)),
        Some((20, 25))
    );

    // One object that is refused again and again is no probing.
    let mut shard = Shard::new(16, idle(&policy));
    for at in 0..60 {
        let seen = named(at, 7, 403);
        assert_eq!(
            analyzer.observe(&mut shard, key, &seen).fired[PROBING],
            None
        );
    }

    // An object that the upstream gave is not counted, whatever its ID.
    let mut shard = Shard::new(16, idle(&policy));
    for at in 0..30u64 {
        let seen = named(at as Tick, 2_000 + at, 200);
        assert_eq!(
            analyzer.observe(&mut shard, key, &seen).fired[PROBING],
            None
        );
    }
}

#[test]
fn many_different_objects_fire_object_spread() {
    let policy = objects();
    let analyzer = Analyzer::new(&policy);
    let key = hashed(TAG_IP, 1);

    let mut shard = Shard::new(16, idle(&policy));
    let mut first = None;
    for at in 0..70u64 {
        let seen = named(at as Tick, 3_000 + at, 200);
        let verdict = analyzer.observe(&mut shard, key, &seen);
        if verdict.fired[SPREAD].is_some() && first.is_none() {
            first = Some(at);
        }
        assert_eq!(verdict.fired[WALK], None);
    }
    // Never under 50 requests, and soon after with an ID each.
    assert!(first.is_some_and(|at| (49..70).contains(&at)), "{first:?}");

    // The same few objects many times are no spread.
    let mut shard = Shard::new(16, idle(&policy));
    for at in 0..200u64 {
        let seen = named(at as Tick, 3_000 + at % 5, 200);
        assert_eq!(analyzer.observe(&mut shard, key, &seen).fired[SPREAD], None);
    }
}

#[test]
fn an_answer_of_the_proxy_itself_names_no_object() {
    let plain = Observation::of(1, None, 403, false, None, hashed(TAG_PATH, 0), false);
    let stopped = plain.with_object(hashed(TAG_OBJECT, 1), Some(1), 0, 403, false);
    assert_eq!(stopped.object, None);
    let asked = plain.with_object(hashed(TAG_OBJECT, 1), Some(1), 3, 403, true);
    let object = asked.object.unwrap();
    assert!(object.denied && object.route == 3 && object.number == Some(1));
    for (status, denied) in [(200, false), (401, true), (404, true), (500, false)] {
        let seen = plain.with_object(hashed(TAG_OBJECT, 1), None, 0, status, true);
        assert_eq!(seen.object.unwrap().denied, denied, "{status}");
    }
}

// The kinds of client.

/// The enumeration signal with its defaults, a sighting signal of 8
/// networks, and the three kinds of client with a factor of 4.
fn kinds(factor: u8) -> ir::Behavior {
    let mut policy = block(
        vec![
            signal(ir::BehaviorSignalId::Enumeration, 3_000, 20, Some(15), 50),
            signal(ir::BehaviorSignalId::IdentityChange, 36_000, 8, Some(8), 70),
        ],
        vec![score(ir::BehaviorScoreId::Auth, 6_000, &[])],
    );
    policy.entities = ir::BehaviorEntities {
        ip: true,
        network: Some(factor),
        subject: true,
    };
    policy
}

fn missing(now: Tick, path: u64) -> Observation {
    Observation {
        now,
        login: None,
        account: None,
        not_found: Some(hashed(TAG_PATH, path)),
        object: None,
        network: None,
        route: None,
        explored: Explored::NONE,
    }
}

/// The request at which a signal first fired for a cell of `entity` that
/// gets `requests` paths that do not exist, one each.
fn first_scan(policy: &ir::Behavior, entity: ir::BehaviorEntity, requests: u64) -> Option<u64> {
    let analyzer = Analyzer::new(policy);
    let mut shard = Shard::new(8, idle(policy));
    let key = hashed(TAG_NETWORK, 1);
    (1..=requests).find(|&at| {
        let verdict = analyzer.observe_as(&mut shard, key, &missing(10, at), entity);
        verdict.fired[2].is_some()
    })
}

#[test]
fn a_network_needs_the_factor_times_what_an_address_needs() {
    use ir::BehaviorEntity::{Ip, Network, Subject};
    // An address and a subject: 20 answers on 15 paths.
    assert_eq!(first_scan(&kinds(4), Ip, 200), Some(20));
    assert_eq!(first_scan(&kinds(4), Subject, 200), Some(20));
    // A network: 80 on 60 with the default factor, and as an address with 1.
    assert_eq!(first_scan(&kinds(4), Network, 200), Some(80));
    assert_eq!(first_scan(&kinds(1), Network, 200), Some(20));
    assert_eq!(first_scan(&kinds(2), Network, 200), Some(40));
    // `observe` is the cell of an address.
    let (policy, key) = (kinds(4), hashed(TAG_IP, 1));
    let analyzer = Analyzer::new(&policy);
    let mut shard = Shard::new(8, idle(&policy));
    let fired = (1..=20).map(|at| analyzer.observe(&mut shard, key, &missing(10, at)).fired[2]);
    assert!(fired.last().unwrap().is_some());
}

#[test]
fn the_distinct_count_of_a_network_stops_at_what_a_set_can_tell() {
    // 15 paths times 16 would be 240, and a set cannot tell that from a
    // full one. The test stops at 150, so it can be met.
    let policy = kinds(16);
    let at = first_scan(&policy, ir::BehaviorEntity::Network, 2_000).unwrap();
    // The answers are 20 times 16, and by then the paths are far above 150.
    assert_eq!(at, 320);
    // A factor that no compiler would emit is the largest one, and not a
    // number that makes every threshold unreachable.
    let mut wild = kinds(4);
    wild.entities.network = Some(255);
    assert_eq!(
        first_scan(&wild, ir::BehaviorEntity::Network, 2_000),
        Some(320)
    );
}

fn sighting(now: Tick, network: u64) -> Observation {
    Observation {
        now,
        login: None,
        account: None,
        not_found: None,
        object: None,
        network: None,
        route: None,
        explored: Explored::NONE,
    }
    .from_network(hashed(TAG_NETWORK, network))
}

#[test]
fn identity_change_counts_networks_and_only_for_a_subject() {
    use ir::BehaviorEntity::{Ip, Network, Subject};
    let policy = kinds(4);
    let analyzer = Analyzer::new(&policy);
    let key = hashed(TAG_SUBJECT, 1);
    // A thousand requests from one network are one network.
    let mut shard = Shard::new(8, idle(&policy));
    for at in 0..1_000 {
        let verdict = analyzer.observe_as(&mut shard, key, &sighting(10 + at, 7), Subject);
        assert_eq!(verdict.fired[6], None);
        assert_eq!(verdict.sampled, 1 << 6);
    }
    // Seven networks are under the test whatever the keys are, and with
    // one or two more the signal fires once: two networks can share a bit.
    for seed in 0..50u64 {
        let mut shard = Shard::new(8, idle(&policy));
        let mut first = None;
        for at in 0..12u64 {
            let seen = sighting(10 + at as Tick, seed * 100 + at);
            let verdict = analyzer.observe_as(&mut shard, key, &seen, Subject);
            if let Some(fired) = verdict.fired[6] {
                assert!(first.is_none(), "fired twice in one bucket");
                first = Some(at);
                // The samples are the networks, and the weight is 70.
                assert_eq!((fired.samples, fired.contribution), (8, 35));
                assert_eq!(verdict.scores[0], 35);
            }
        }
        assert!(matches!(first, Some(7..=9)), "seed {seed}: {first:?}");
    }
    // The cell of an address and the cell of a network never count them.
    for entity in [Ip, Network] {
        let mut shard = Shard::new(8, idle(&policy));
        for at in 0..40u64 {
            let seen = sighting(10 + at as Tick, at);
            let verdict = analyzer.observe_as(&mut shard, key, &seen, entity);
            assert_eq!(verdict.fired[6], None);
            assert_eq!(verdict.sampled, 0);
        }
    }
    // A request without a network is no sighting, also for a subject.
    let mut shard = Shard::new(8, idle(&policy));
    let plain = missing(10, 1);
    let verdict = analyzer.observe_as(&mut shard, key, &plain, Subject);
    assert_eq!(verdict.sampled, 1 << 2);
}

#[test]
fn the_verdict_says_what_the_request_was_a_sample_of() {
    let policy = crate::replay::tests::policy();
    let analyzer = Analyzer::new(&policy);
    let mut shard = Shard::new(8, idle(&policy));
    let key = hashed(TAG_IP, 1);
    // A failed sign-in is a sample of both sign-in signals.
    let verdict = analyzer.observe(&mut shard, key, &failure(10, 1));
    assert_eq!(verdict.sampled, 0b11);
    // A path that does not exist is a sample of the scan, and a request
    // that found its page is a sample of nothing.
    assert_eq!(
        analyzer.observe(&mut shard, key, &missing(11, 1)).sampled,
        0b100
    );
    let found = Observation {
        not_found: None,
        ..missing(12, 1)
    };
    assert_eq!(analyzer.observe(&mut shard, key, &found).sampled, 0);
    // A signal that the policy does not name has no samples.
    let only = block(
        vec![signal(
            ir::BehaviorSignalId::Enumeration,
            3_000,
            20,
            Some(15),
            50,
        )],
        vec![],
    );
    let analyzer = Analyzer::new(&only);
    let mut shard = Shard::new(8, idle(&only));
    assert_eq!(
        analyzer.observe(&mut shard, key, &failure(10, 1)).sampled,
        0
    );
    // An object that was refused is a failure, and one that was read is a
    // sample that is none: only the first is among the failures.
    let objects = objects();
    let analyzer = Analyzer::new(&objects);
    let mut shard = Shard::new(8, idle(&objects));
    let refused = analyzer
        .observe(&mut shard, key, &named(10, 1, 403))
        .sampled;
    let read = analyzer
        .observe(&mut shard, key, &named(11, 2, 200))
        .sampled;
    assert_eq!((refused, read), (0b11_0000, 0b10_0000));
    assert_eq!(refused & FAILURE_SAMPLES, 0b1_0000);
    assert_eq!(read & FAILURE_SAMPLES, 0);
}

const ORDER: usize = ir::BehaviorSignalId::UnusualOrder as usize;
// The places of the shop of `ordered`.
const HOME: u16 = 0;
const CATALOG: u16 = 1;
const ITEM: u16 = 2;
const CART: u16 = 3;
const CHECKOUT: u16 = 4;
const ACCOUNT: u16 = 5;
const EXPORT: u16 = 6;

fn on(now: Tick, route: u16) -> Observation {
    Observation {
        now,
        login: None,
        account: None,
        not_found: None,
        object: None,
        network: None,
        route: Some(route),
        explored: Explored::NONE,
    }
}

/// Whether each request of a visit was in order, for one address.
fn visit(policy: &ir::Behavior, requests: &[(Tick, u16)]) -> Vec<Option<bool>> {
    let analyzer = Analyzer::new(policy);
    let mut shard = Shard::new(8, idle(policy));
    let key = hashed(TAG_IP, 1);
    let asked = requests.iter();
    asked
        .map(|(now, route)| analyzer.observe(&mut shard, key, &on(*now, *route)).hop)
        .collect()
}

#[test]
fn a_request_is_in_order_when_a_visit_starts_with_it_or_it_follows() {
    let policy = crate::replay::tests::ordered();
    let (yes, no) = (Some(true), Some(false));
    // Home, catalog, item: as the shop leads. The checkout follows none of
    // them, and home is where a visit starts, whatever came before.
    let walk = [HOME, CATALOG, ITEM, CHECKOUT, HOME];
    let walk: Vec<_> = walk.into_iter().map(|route| (10, route)).collect();
    assert_eq!(visit(&policy, &walk), [yes, yes, yes, no, yes]);
    // A visit that starts where no visit starts is out of order once, and
    // in order from there on.
    let deep = [ITEM, ITEM, CART, CHECKOUT];
    let deep: Vec<_> = deep.into_iter().map(|route| (10, route)).collect();
    assert_eq!(visit(&policy, &deep), [no, yes, yes, yes]);
    // A request out of order is a sample of the signal and nothing else is.
    let analyzer = Analyzer::new(&policy);
    let mut shard = Shard::new(8, idle(&policy));
    let key = hashed(TAG_IP, 1);
    let sampled = |shard: &mut Shard, route| analyzer.observe(shard, key, &on(10, route)).sampled;
    assert_eq!(sampled(&mut shard, HOME), 0);
    assert_eq!(sampled(&mut shard, EXPORT), 1 << ORDER);
    assert_eq!(1u16 << ORDER & FAILURE_SAMPLES, 0);
}

#[test]
fn the_trail_is_the_last_four_different_routes() {
    let policy = crate::replay::tests::ordered();
    let (yes, no) = (Some(true), Some(false));
    let at = |routes: &[u16]| -> Vec<(Tick, u16)> { routes.iter().map(|r| (10, *r)).collect() };
    // Home, account, catalog, then ten items and the cart: the account is
    // still one of the last four different routes, so the export follows.
    let mut long = vec![HOME, ACCOUNT, CATALOG];
    long.extend([ITEM; 10]);
    long.extend([CART, EXPORT]);
    assert_eq!(visit(&policy, &at(&long)).last(), Some(&yes));
    assert!(visit(&policy, &at(&long)).iter().all(|hop| *hop == yes));
    // One more route between them, and the account has left the trail.
    let mut longer = vec![HOME, ACCOUNT, CATALOG, ITEM, CART, CHECKOUT, EXPORT];
    assert_eq!(visit(&policy, &at(&longer)).last(), Some(&no));
    // Two people behind one address, each on a way of their own.
    longer = vec![
        HOME, HOME, CATALOG, ACCOUNT, ITEM, ACCOUNT, CART, EXPORT, CHECKOUT,
    ];
    assert!(visit(&policy, &at(&longer)).iter().all(|hop| *hop == yes));
}

#[test]
fn a_pause_longer_than_the_gap_ends_the_visit() {
    let policy = crate::replay::tests::ordered();
    let (yes, no) = (Some(true), Some(false));
    // The gap is 6,000 ticks. At the gap the visit goes on.
    let kept = [(10, HOME), (20, CATALOG), (6_020, ITEM)];
    assert_eq!(visit(&policy, &kept), [yes, yes, yes]);
    // One tick later it is over, and an item starts no visit.
    let over = [(10, HOME), (20, CATALOG), (6_021, ITEM), (6_022, CART)];
    assert_eq!(visit(&policy, &over), [yes, yes, no, yes]);
}

#[test]
fn the_places_of_another_list_of_routes_are_no_trail() {
    let policy = crate::replay::tests::ordered();
    let mut other = policy.clone();
    other.order.as_mut().unwrap().mark = 7;
    let (old, new) = (Analyzer::new(&policy), Analyzer::new(&other));
    let mut shard = Shard::new(8, idle(&policy));
    let key = hashed(TAG_IP, 1);
    assert_eq!(old.observe(&mut shard, key, &on(10, HOME)).hop, Some(true));
    assert_eq!(
        old.observe(&mut shard, key, &on(10, CATALOG)).hop,
        Some(true)
    );
    // The same cell under an order with another list of routes: the place
    // of the catalog may be the place of another route there.
    assert_eq!(new.observe(&mut shard, key, &on(10, ITEM)).hop, Some(false));
    assert_eq!(new.observe(&mut shard, key, &on(10, CART)).hop, Some(true));
}

#[test]
fn a_network_has_no_order_and_a_subject_has_one() {
    use ir::BehaviorEntity::{Network, Subject};
    let policy = crate::replay::tests::ordered();
    let analyzer = Analyzer::new(&policy);
    let mut shard = Shard::new(8, idle(&policy));
    for at in 0..40 {
        let seen = on(
            10 + at,
            if at.is_multiple_of(2) {
                CHECKOUT
            } else {
                EXPORT
            },
        );
        let verdict = analyzer.observe_as(&mut shard, hashed(TAG_NETWORK, 1), &seen, Network);
        assert_eq!(
            (verdict.hop, verdict.sampled, verdict.fired[ORDER]),
            (None, 0, None)
        );
    }
    let mut fired = 0;
    for at in 0..40 {
        let seen = on(
            10 + at,
            if at.is_multiple_of(2) {
                CHECKOUT
            } else {
                EXPORT
            },
        );
        let verdict = analyzer.observe_as(&mut shard, hashed(TAG_SUBJECT, 1), &seen, Subject);
        assert_eq!(verdict.hop, Some(false));
        fired += usize::from(verdict.fired[ORDER].is_some());
    }
    assert_eq!(fired, 1);
}

#[test]
fn unusual_order_needs_its_least_and_half_of_the_requests() {
    let policy = crate::replay::tests::ordered();
    let analyzer = Analyzer::new(&policy);
    let key = hashed(TAG_IP, 1);
    let jump = |at: u32| {
        on(
            10,
            if at.is_multiple_of(2) {
                CHECKOUT
            } else {
                EXPORT
            },
        )
    };
    // Nothing but jumps: the fifth fires, and no other in the same bucket.
    let mut shard = Shard::new(8, idle(&policy));
    let fired: Vec<_> = (0..20)
        .map(|at| analyzer.observe(&mut shard, key, &jump(at)).fired[ORDER])
        .collect();
    let expected = Fired {
        contribution: 20,
        confidence: 50,
        samples: 5,
    };
    assert_eq!(fired[4], Some(expected));
    assert_eq!(fired.iter().flatten().count(), 1);
    // Twelve requests in order first: the jumps are half of all at the
    // twelfth of them.
    let mut shard = Shard::new(8, idle(&policy));
    for route in [HOME, CATALOG, ITEM, ITEM, CART, CHECKOUT].repeat(2) {
        let verdict = analyzer.observe(&mut shard, key, &on(10, route));
        assert_eq!((verdict.hop, verdict.fired[ORDER]), (Some(true), None));
    }
    // Nothing leads to the export from there, and nothing from itself.
    // The checkout between two of them would be in order again, because
    // the cart is still one of the last four routes.
    let fired: Vec<_> = (1..=14)
        .map(|_| analyzer.observe(&mut shard, key, &on(10, EXPORT)).fired[ORDER])
        .collect();
    assert_eq!(fired.iter().position(Option::is_some), Some(11));
    assert_eq!(
        fired[11].map(|fired| (fired.samples, fired.confidence)),
        Some((12, 75))
    );
}

#[test]
fn what_is_no_part_of_an_order_counts_nothing() {
    let policy = crate::replay::tests::ordered();
    let key = hashed(TAG_IP, 1);
    // A route that the order does not name, and a request without a route.
    let analyzer = Analyzer::new(&policy);
    let mut shard = Shard::new(8, idle(&policy));
    let none = Observation {
        route: None,
        ..on(10, 0)
    };
    for seen in [on(10, 7), on(10, 900), on(10, u16::MAX), none] {
        let verdict = analyzer.observe(&mut shard, key, &seen);
        assert_eq!((verdict.hop, verdict.sampled), (None, 0));
    }
    // Such a request does not move the trail either.
    assert_eq!(
        analyzer.observe(&mut shard, key, &on(10, HOME)).hop,
        Some(true)
    );
    assert_eq!(analyzer.observe(&mut shard, key, &on(10, 7)).hop, None);
    assert_eq!(
        analyzer.observe(&mut shard, key, &on(10, CATALOG)).hop,
        Some(true)
    );
    // A block without an order, and an order without its signal.
    let mut plain = policy.clone();
    plain.order = None;
    let mut silent = policy.clone();
    silent.signals.clear();
    for block in [plain, silent] {
        let analyzer = Analyzer::new(&block);
        let mut shard = Shard::new(8, idle(&block));
        let verdict = analyzer.observe(&mut shard, key, &on(10, EXPORT));
        assert_eq!((verdict.hop, verdict.sampled), (None, 0));
    }
}

#[test]
fn an_order_that_no_compiler_would_emit_cannot_panic() {
    let mut policy = crate::replay::tests::ordered();
    let key = hashed(TAG_IP, 1);
    let wild = [
        // More routes than places, and rows for none of them.
        ir::BehaviorOrder {
            gap_ticks: 0,
            routes: (0..300).collect(),
            first: u64::MAX,
            after: Vec::new(),
            mark: 0,
        },
        // Routes in no order and twice, and more rows than routes.
        ir::BehaviorOrder {
            gap_ticks: u32::MAX,
            routes: vec![u16::MAX, 3, 3, 0],
            first: 0,
            after: vec![u64::MAX; 200],
            mark: u16::MAX,
        },
        ir::BehaviorOrder {
            gap_ticks: 1,
            routes: Vec::new(),
            first: 1,
            after: vec![1],
            mark: 1,
        },
    ];
    for order in wild {
        policy.order = Some(order);
        let analyzer = Analyzer::new(&policy);
        let mut shard = Shard::new(8, idle(&policy));
        for at in 0..500u32 {
            let route = [0, 3, 63, 64, 299, 300, u16::MAX][at as usize % 7];
            let verdict = analyzer.observe(&mut shard, key, &on(at * 7, route));
            assert!(verdict.scores.iter().all(|score| *score <= 1_000));
        }
    }
}

/// What a signal needs before it fires: samples and distinct values.
fn needs(analyzer: &Analyzer, id: ir::BehaviorSignalId) -> (u32, u16) {
    let signal = analyzer.signals[id as usize].as_ref().unwrap();
    (signal.min, signal.distinct)
}

#[test]
fn a_replica_that_counts_alone_needs_its_part_of_the_samples() {
    use ir::BehaviorSignalId::*;
    let mut block = block(
        vec![
            signal(AuthFailureBurst, 3_000, 10, None, 60),
            signal(CredentialStuffing, 6_000, 10, Some(5), 80),
            signal(Enumeration, 3_000, 20, Some(15), 50),
            signal(IdentityChange, 36_000, 3, Some(3), 50),
            signal(UnusualOrder, 3_000, 1, None, 40),
        ],
        Vec::new(),
    );
    block.entities.subject = true;
    // One replica, and the analyzer of before: what the policy says.
    for analyzer in [Analyzer::new(&block), Analyzer::divided(&block, 1)] {
        assert_eq!(needs(&analyzer, AuthFailureBurst), (10, 0));
        assert_eq!(needs(&analyzer, CredentialStuffing), (10, 5));
        assert_eq!(needs(&analyzer, Enumeration), (20, 15));
        assert_eq!(needs(&analyzer, IdentityChange), (3, 3));
        assert_eq!(needs(&analyzer, UnusualOrder), (1, 0));
    }
    // No replica at all is one.
    assert_eq!(needs(&Analyzer::divided(&block, 0), Enumeration), (20, 15));
    // Two and three: the part of each, rounded up.
    let two = Analyzer::divided(&block, 2);
    assert_eq!(needs(&two, AuthFailureBurst), (5, 0));
    assert_eq!(needs(&two, CredentialStuffing), (5, 3));
    assert_eq!(needs(&two, Enumeration), (10, 8));
    assert_eq!(needs(&two, IdentityChange), (2, 2));
    assert_eq!(needs(&two, UnusualOrder), (1, 0));
    let three = Analyzer::divided(&block, 3);
    assert_eq!(needs(&three, AuthFailureBurst), (4, 0));
    assert_eq!(needs(&three, CredentialStuffing), (4, 2));
    assert_eq!(needs(&three, Enumeration), (7, 5));
    // More replicas than samples: one sample, one value, and two networks
    // for a subject, because every subject has one.
    for replicas in [64, 1_000, u32::MAX] {
        let many = Analyzer::divided(&block, replicas);
        assert_eq!(needs(&many, AuthFailureBurst), (1, 0), "{replicas}");
        assert_eq!(needs(&many, CredentialStuffing), (1, 1), "{replicas}");
        assert_eq!(needs(&many, Enumeration), (1, 1), "{replicas}");
        assert_eq!(needs(&many, IdentityChange).1, 2, "{replicas}");
    }
    // The windows, the weights and the stages are the ones of the policy.
    let (one, many) = (Analyzer::new(&block), Analyzer::divided(&block, 7));
    for id in [AuthFailureBurst, CredentialStuffing, Enumeration] {
        let (a, b) = (
            one.signals[id as usize].as_ref().unwrap(),
            many.signals[id as usize].as_ref().unwrap(),
        );
        assert_eq!((a.width, a.span, a.weight), (b.width, b.span, b.weight));
    }
}

// Exploration.

/// The four signals of exploration with small thresholds, over 12 routes
/// that the block counts: the positions 0, 2, 4 and so on of the policy.
fn exploring() -> ir::Behavior {
    use ir::BehaviorSignalId::*;
    let mut policy = block(
        vec![
            signal(RouteSweep, 6_000, 8, Some(8), 60),
            signal(InputProbing, 3_000, 6, Some(3), 50),
            signal(AccessProbing, 3_000, 6, Some(4), 50),
            signal(ParameterProbing, 6_000, 20, Some(20), 40),
        ],
        vec![
            score(ir::BehaviorScoreId::Bot, 6_000, &[(50, 20, "BHV_BOT_SEEN")]),
            score(
                ir::BehaviorScoreId::Recon,
                6_000,
                &[(50, 20, "BHV_RECON_SEEN")],
            ),
        ],
    );
    policy.routes = (0..12).map(|rank| rank * 2).collect();
    policy
}

/// A request on the route at `route` of the policy with `explored`.
fn explores(now: Tick, route: Option<u16>, explored: Explored) -> Observation {
    Observation {
        now,
        login: None,
        account: None,
        not_found: None,
        object: None,
        network: None,
        route,
        explored,
    }
}

const SWEEP: usize = ir::BehaviorSignalId::RouteSweep as usize;
const INPUT: usize = ir::BehaviorSignalId::InputProbing as usize;
const ACCESS: usize = ir::BehaviorSignalId::AccessProbing as usize;
const NAMING: usize = ir::BehaviorSignalId::ParameterProbing as usize;

#[test]
fn a_sweep_fires_at_its_routes_and_not_for_a_client_that_stays_on_a_few() {
    let policy = exploring();
    let analyzer = Analyzer::new(&policy);
    let mut shard = Shard::new(8, idle(&policy));
    let on = |route: u16| explores(10, Some(route), Explored::NONE);
    // A client that uses three routes, however often, and one that uses
    // seven: one fewer than the signal needs. Routes are counted exactly.
    let (few, nearly) = (hashed(TAG_IP, 1), hashed(TAG_IP, 2));
    for request in 0..300u16 {
        let verdict = analyzer.observe(&mut shard, few, &on(request % 3 * 2));
        assert_eq!(verdict.fired[SWEEP], None, "{request}");
        assert_eq!(verdict.sampled, 1 << SWEEP);
        let verdict = analyzer.observe(&mut shard, nearly, &on(request % 7 * 2));
        assert_eq!(verdict.fired[SWEEP], None, "{request}");
    }
    // A client that asks for one route after the other fires at the eighth.
    let mapper = hashed(TAG_IP, 3);
    for rank in 0..7u16 {
        let verdict = analyzer.observe(&mut shard, mapper, &on(rank * 2));
        assert_eq!(verdict.fired[SWEEP], None, "{rank}");
    }
    let verdict = analyzer.observe(&mut shard, mapper, &on(14));
    let fired = verdict.fired[SWEEP].unwrap();
    assert_eq!(
        (fired.samples, fired.confidence, fired.contribution),
        (8, 50, 30)
    );
    // It feeds the two scores of the signal and no other.
    assert_eq!(verdict.scores, [0, 30, 30]);
    // Once in a bucket of its window, whatever follows.
    for rank in 8..12u16 {
        let verdict = analyzer.observe(&mut shard, mapper, &on(rank * 2));
        assert_eq!(verdict.fired[SWEEP], None);
    }
    // A route that the block does not count is no sample, and neither is
    // a request on no route.
    let other = hashed(TAG_IP, 4);
    for seen in [on(1), on(23), on(24), on(9_999)] {
        assert_eq!(analyzer.observe(&mut shard, other, &seen).sampled, 0);
    }
    let none = explores(10, None, Explored::NONE);
    assert_eq!(analyzer.observe(&mut shard, other, &none).sampled, 0);
}

#[test]
fn a_sweep_is_of_one_client_and_never_of_a_network() {
    let mut policy = exploring();
    policy.entities = ir::BehaviorEntities {
        ip: true,
        network: Some(1),
        subject: true,
    };
    let analyzer = Analyzer::new(&policy);
    let mut shard = Shard::new(8, idle(&policy));
    let (network, subject) = (hashed(TAG_NETWORK, 1), hashed(TAG_SUBJECT, 1));
    let mut fired = [false; 2];
    for rank in 0..12u16 {
        let seen = explores(10, Some(rank * 2), Explored::NONE);
        let of = ir::BehaviorEntity::Network;
        let verdict = analyzer.observe_as(&mut shard, network, &seen, of);
        assert_eq!((verdict.sampled, verdict.fired[SWEEP]), (0, None));
        let of = ir::BehaviorEntity::Subject;
        let verdict = analyzer.observe_as(&mut shard, subject, &seen, of);
        assert_eq!(verdict.sampled, 1 << SWEEP);
        fired[1] |= verdict.fired[SWEEP].is_some();
    }
    assert_eq!(fired, [false, true]);
    assert_eq!(FAILURE_SAMPLES & 1 << SWEEP, 0);
    assert_eq!(FAILURE_SAMPLES & 1 << NAMING, 0);
    assert_ne!(FAILURE_SAMPLES & 1 << INPUT, 0);
    assert_ne!(FAILURE_SAMPLES & 1 << ACCESS, 0);
}

#[test]
fn refused_input_counts_over_routes_and_not_on_one() {
    let policy = exploring();
    let analyzer = Analyzer::new(&policy);
    let mut shard = Shard::new(8, idle(&policy));
    let refused = Explored {
        input: true,
        ..Explored::NONE
    };
    // A client of an application with a fault sends what one route refuses,
    // again and again, and a second route now and then: two routes.
    let broken = hashed(TAG_IP, 1);
    for request in 0..200u16 {
        let seen = explores(10, Some(request % 2 * 2), refused);
        let verdict = analyzer.observe(&mut shard, broken, &seen);
        assert_eq!(verdict.fired[INPUT], None, "{request}");
        // It is a request on a route too, so a sample of the sweep.
        assert_eq!(verdict.sampled, 1 << INPUT | 1 << SWEEP);
    }
    // A third route makes it three.
    let verdict = analyzer.observe(&mut shard, broken, &explores(10, Some(4), refused));
    let fired = verdict.fired[INPUT].unwrap();
    assert_eq!((fired.samples, fired.confidence), (201, 100));
    assert_eq!(fired.contribution, 50);
    // An answer that refuses nothing is no sample, and neither is a
    // refusal on a route that the block does not count.
    let other = hashed(TAG_IP, 2);
    let fine = explores(10, Some(0), Explored::NONE);
    assert_eq!(
        analyzer.observe(&mut shard, other, &fine).sampled,
        1 << SWEEP
    );
    let outside = explores(10, Some(1), refused);
    assert_eq!(analyzer.observe(&mut shard, other, &outside).sampled, 0);
}

#[test]
fn forbidden_paths_count_when_they_are_many() {
    let policy = exploring();
    let analyzer = Analyzer::new(&policy);
    let mut shard = Shard::new(8, idle(&policy));
    let forbidden = |path: u64| Explored {
        forbidden: Some(hashed(TAG_PATH, path)),
        ..Explored::NONE
    };
    // One page that a person may not see, asked for many times.
    let person = hashed(TAG_IP, 1);
    for request in 0..50 {
        let seen = explores(10, None, forbidden(7));
        let verdict = analyzer.observe(&mut shard, person, &seen);
        assert_eq!(verdict.fired[ACCESS], None, "{request}");
        assert_eq!(verdict.sampled, 1 << ACCESS);
    }
    // A client that tries one path after the other.
    let prober = hashed(TAG_IP, 2);
    let mut fired = Vec::new();
    for path in 0..12u64 {
        let seen = explores(10, None, forbidden(100 + path));
        let verdict = analyzer.observe(&mut shard, prober, &seen);
        fired.extend(verdict.fired[ACCESS].map(|fired| (path, fired.samples)));
    }
    // Once, and not before it had its six samples.
    assert_eq!(fired.len(), 1, "{fired:?}");
    assert!(fired[0].1 >= 6 && fired[0].0 + 1 == u64::from(fired[0].1));
}

#[test]
fn names_of_parameters_count_when_they_are_many_and_different() {
    let policy = exploring();
    let analyzer = Analyzer::new(&policy);
    let mut shard = Shard::new(8, idle(&policy));
    let named = |from: u64, count: u64| Explored {
        names: Names::of((from..from + count).map(|name| hashed(TAG_NAME, name))),
        ..Explored::NONE
    };
    // An application with five names in every request.
    let person = hashed(TAG_IP, 1);
    for request in 0..100 {
        let verdict = analyzer.observe(&mut shard, person, &explores(10, None, named(0, 5)));
        assert_eq!(verdict.fired[NAMING], None, "{request}");
        assert_eq!(verdict.sampled, 1 << NAMING);
    }
    // A client that tries eight new names with each request: 16 names
    // after two requests, which are fewer than the 20 of the signal, and
    // 48 different ones after six.
    let prober = hashed(TAG_IP, 2);
    let mut fired = Vec::new();
    for request in 0..6u64 {
        let seen = explores(10, None, named(1_000 + request * 8, 8));
        let verdict = analyzer.observe(&mut shard, prober, &seen);
        fired.extend(verdict.fired[NAMING].map(|fired| (request, fired.samples)));
    }
    assert_eq!(fired.len(), 1, "{fired:?}");
    assert!(fired[0].0 >= 2, "{fired:?}");
    assert_eq!(u64::from(fired[0].1), (fired[0].0 + 1) * 8);
    // A request without a query is no sample.
    let none = explores(10, None, Explored::NONE);
    assert_eq!(analyzer.observe(&mut shard, prober, &none).sampled, 0);
}

#[test]
fn names_are_at_most_sixteen_and_each_a_bit_of_128() {
    assert!(Names::NONE.is_empty());
    assert_eq!(Names::NONE.bits(), [0u8; 0]);
    let many = Names::of((0..40).map(|name| hashed(TAG_NAME, name)));
    assert_eq!(many.bits().len(), 16);
    assert!(many.bits().iter().all(|bit| *bit < 128));
    // The bit of a name is the one that a set gives its hash.
    let one = hashed(TAG_NAME, 7);
    assert_eq!(Names::of([one]).bits(), [one.as_bytes()[15] & 0x7f]);
    // What another replica sent: the same bounds.
    assert_eq!(Names::from_bits(&[]), Some(Names::NONE));
    assert_eq!(Names::from_bits(&[0, 127]).unwrap().bits(), [0, 127]);
    assert_eq!(Names::from_bits(&[128]), None);
    assert_eq!(Names::from_bits(&[1; 17]), None);
    assert!(Names::from_bits(&[1; 16]).is_some());
}

#[test]
fn an_answer_says_what_the_upstream_refused() {
    let node = |role| ir::RouteBehavior {
        role,
        account: None,
        failure_status: vec![401, 403],
        object: None,
    };
    let (api, login) = (node(ir::BehaviorRole::Api), node(ir::BehaviorRole::Login));
    let object = node(ir::BehaviorRole::Object);
    let path = hashed(TAG_PATH, 1);
    let of = |route: Option<&ir::RouteBehavior>, status: u16, upstream: bool| {
        Observation::of(10, route, status, false, None, path, upstream).explored
    };
    // Every status that refuses what was sent, from the upstream alone.
    for status in ir::BehaviorSignalId::INPUT_REFUSALS {
        assert!(of(Some(&api), status, true).input, "{status}");
        assert!(of(Some(&login), status, true).input, "{status}");
        assert!(!of(Some(&api), status, false).input, "{status}");
    }
    // The statuses of other signals, and an answer that refuses nothing.
    for status in [200, 302, 401, 403, 404, 405, 409, 429, 500, 503] {
        assert!(!of(Some(&api), status, true).input, "{status}");
    }
    // A `403` of the upstream on a route with the role `api`, or on a
    // request without a node, and never on a sign-in or an object.
    assert_eq!(of(Some(&api), 403, true).forbidden, Some(path));
    assert_eq!(of(None, 403, true).forbidden, Some(path));
    assert_eq!(of(Some(&api), 403, false).forbidden, None);
    assert_eq!(of(Some(&api), 401, true).forbidden, None);
    assert_eq!(of(Some(&login), 403, true).forbidden, None);
    assert_eq!(of(Some(&object), 403, true).forbidden, None);
    // The names come from the request and not from the answer.
    assert!(of(Some(&api), 403, true).names.is_empty());
    let names = Names::of([hashed(TAG_NAME, 1)]);
    let seen = Observation::of(10, Some(&api), 200, false, None, path, true).with_names(names);
    assert_eq!(seen.explored.names, names);
}

#[test]
fn replicas_that_count_alone_need_a_part_of_the_routes_and_two_at_the_least() {
    let policy = exploring();
    let needs = |analyzer: &Analyzer, at: usize| {
        let signal = analyzer.signals[at].as_ref().unwrap();
        (signal.min, signal.distinct)
    };
    let one = Analyzer::new(&policy);
    assert_eq!(needs(&one, SWEEP), (8, 8));
    assert_eq!(needs(&one, INPUT), (6, 3));
    let two = Analyzer::divided(&policy, 2);
    assert_eq!(needs(&two, SWEEP), (4, 4));
    assert_eq!(needs(&two, INPUT), (3, 2));
    assert_eq!(needs(&two, NAMING), (10, 10));
    // One route is what every client asks for, so a sweep needs two.
    let many = Analyzer::divided(&policy, 1_000);
    assert_eq!(needs(&many, SWEEP), (1, 2));
    assert_eq!(needs(&many, INPUT), (1, 1));
    assert_eq!(needs(&many, ACCESS), (1, 1));
}

#[test]
fn a_block_without_counted_routes_counts_no_route() {
    // The routes of the block are what gives a route its bit: without
    // them a request on a route is no sample of the two signals.
    let mut policy = exploring();
    policy.routes.clear();
    let analyzer = Analyzer::new(&policy);
    let mut shard = Shard::new(8, idle(&policy));
    let refused = Explored {
        input: true,
        ..Explored::NONE
    };
    let key = hashed(TAG_IP, 1);
    for route in 0..24u16 {
        let seen = explores(10, Some(route), refused);
        assert_eq!(analyzer.observe(&mut shard, key, &seen).sampled, 0);
    }
}
