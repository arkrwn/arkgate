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
    }
}

#[test]
fn an_observation_is_classified_as_the_adr_says() {
    let node = |role| ir::RouteBehavior {
        role,
        account: None,
        failure_status: vec![401, 403],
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
    // Another error of a login route is neither.
    assert_eq!(of(Some(&login), 400, false), plain);
    assert_eq!(of(Some(&login), 500, false), plain);
    // No other route has failed logins, and an account is never taken from one.
    assert_eq!(of(Some(&api), 401, false), plain);
    assert_eq!(of(None, 401, false), plain);
    // A local answer of the proxy is no sign-in success or failure.
    for route in [Some(&login), Some(&api), None] {
        for status in [200, 401, 403, 404] {
            let expected = Observation {
                not_found: matches!(status, 404 | 405).then_some(path),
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
    assert!(first.0.iter().any(|verdict| verdict.fired != [None; 3]));
}
