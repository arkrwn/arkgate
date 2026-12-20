#![no_main]

// Arbitrary policies and arbitrary observations of a few entities. Nothing
// panics, every bound of a verdict holds, a signal fires once per bucket,
// a score never rises without a firing, and a second run of the same
// observations gives the same verdicts and the same cells.

use arkgate_behavior::{Analyzer, Cell, Hashed, Login, Observation, Shard, Verdict};
use arkgate_engine::{Mode, ReasonCode, ir};
use libfuzzer_sys::fuzz_target;
use std::num::NonZeroU32;

const ENTITIES: u8 = 6;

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
        let at = 1 + index * 4;
        if byte(0) >> index & 1 == 0 {
            signals.push(ir::BehaviorSignal {
                id,
                // From no window at all, which a compiler refuses, to 6,553 seconds.
                window_ticks: u32::from(byte(at)) << (byte(0) >> 4 & 7),
                min_samples: u16::from(byte(at + 1) % 16),
                distinct: (index > 0).then_some(u16::from(byte(at + 2) % 16)),
                weight: byte(at + 3),
            });
        }
    }
    let mut scores = Vec::new();
    for (index, id) in ir::BehaviorScoreId::ALL.into_iter().enumerate() {
        let at = 13 + index * 3;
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
        .map(|(entity, seen)| analyzer.observe(&mut shard, hashed(1, *entity), seen))
        .collect();
    shard.check();
    assert_eq!(shard.stats().refused, 0);
    let cells = (0..ENTITIES)
        .map(|entity| shard.get(&hashed(1, entity), u32::MAX).cloned())
        .collect();
    (verdicts, cells)
}

fuzz_target!(|data: &[u8]| {
    let (head, steps) = data.split_at(data.len().min(22));
    let policy = policy(head);
    let seen = observations(steps);
    let (verdicts, cells) = run(&policy, &seen);

    let analyzer = Analyzer::new(&policy);
    let mut clock = 0u32;
    // The bucket of the last firing of each signal, and the last scores.
    let mut last = [[None; 3]; ENTITIES as usize];
    let mut scores = [[0u16; 3]; ENTITIES as usize];
    for ((entity, seen), verdict) in seen.iter().zip(&verdicts) {
        let entity = usize::from(*entity);
        clock = clock.max(seen.now);
        assert!(!verdict.refused);
        for signal in &policy.signals {
            let index = signal.id as usize;
            let Some(fired) = verdict.fired[index] else {
                continue;
            };
            assert!(matches!(fired.confidence, 50 | 75 | 100));
            assert!(fired.contribution <= signal.weight.min(100));
            assert!(fired.samples >= u32::from(signal.min_samples).max(1));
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
                assert!(score <= scores[entity][index], "a score rose without a firing");
            }
            scores[entity][index] = score;
        }
    }

    assert!((verdicts, cells) == run(&policy, &seen), "two runs differ");
});
