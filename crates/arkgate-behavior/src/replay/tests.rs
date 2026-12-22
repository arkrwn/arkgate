use std::path::PathBuf;

use arkgate_engine::{Mode, ReasonCode, ir};

use super::generate::FIXTURES;
use super::*;

pub(crate) fn signal(
    id: ir::BehaviorSignalId,
    window_ticks: u32,
    min_samples: u16,
    distinct: Option<u16>,
    weight: u8,
) -> ir::BehaviorSignal {
    ir::BehaviorSignal {
        id,
        window_ticks,
        min_samples,
        distinct,
        weight,
    }
}

pub(crate) fn score(
    id: ir::BehaviorScoreId,
    half_life_ticks: u32,
    stages: &[(u16, u16, &str)],
) -> ir::BehaviorScore {
    let stage = |&(enter, leave, reason): &(u16, u16, &str)| ir::BehaviorStage {
        enter,
        leave,
        action: ir::BehaviorAction::Detect,
        reason: ReasonCode::new(reason).unwrap(),
    };
    ir::BehaviorScore {
        id,
        half_life_ticks,
        stages: stages.iter().map(stage).collect(),
    }
}

pub(crate) fn block(
    signals: Vec<ir::BehaviorSignal>,
    scores: Vec<ir::BehaviorScore>,
) -> ir::Behavior {
    let longest = signals.iter().map(|s| s.window_ticks).max().unwrap_or(10);
    ir::Behavior {
        mode: Mode::Shadow,
        on_store_error: ir::BehaviorStoreError::Local,
        on_error: ir::BehaviorError::Allow,
        signals,
        scores,
        idle_ticks: longest.saturating_mul(2),
    }
}

/// The three signals with the defaults of the ADR and the weights of its
/// example, a half-life of 10 minutes, and stages that only record.
pub(crate) fn policy() -> ir::Behavior {
    use ir::BehaviorScoreId::*;
    use ir::BehaviorSignalId::*;
    block(
        vec![
            signal(AuthFailureBurst, 3_000, 10, None, 60),
            signal(CredentialStuffing, 6_000, 10, Some(5), 80),
            signal(Enumeration, 3_000, 20, Some(15), 50),
        ],
        vec![
            score(
                Auth,
                6_000,
                &[(150, 50, "BHV_AUTH_SEEN"), (400, 150, "BHV_AUTH_HIGH")],
            ),
            score(Bot, 6_000, &[(100, 40, "BHV_BOT_SEEN")]),
            score(Recon, 6_000, &[(100, 40, "BHV_RECON_SEEN")]),
        ],
    )
}

/// The policy of the fixture `hysteresis`, see there.
fn exact(enter: u16, leave: u16) -> ir::Behavior {
    block(
        vec![signal(
            ir::BehaviorSignalId::AuthFailureBurst,
            600,
            1,
            None,
            100,
        )],
        vec![score(
            ir::BehaviorScoreId::Auth,
            16_000,
            &[(enter, leave, "BHV_EXACT")],
        )],
    )
}

/// One line of the output, taken apart again.
#[derive(Debug, Clone, PartialEq)]
struct Line {
    t: u32,
    ip: String,
    fired: Vec<String>,
    /// `auth`, `bot` and `recon` as (score, stage).
    scores: [(u16, u8); 3],
    reasons: Vec<String>,
    refused: bool,
}

fn parse(output: &str) -> Vec<Line> {
    let list = |text: &str| -> Vec<String> {
        let items = text.split(',').filter(|item| *item != "-");
        items
            .map(|item| item.split(':').next().unwrap().to_string())
            .collect()
    };
    let line = |line: &str| {
        let words: Vec<&str> = line.split(' ').collect();
        let value = |at: usize| words[at].split_once('=').unwrap().1;
        let pair = |at: usize| {
            let (score, stage) = value(at).split_once('/').unwrap();
            (score.parse().unwrap(), stage.parse().unwrap())
        };
        Line {
            t: value(0).parse().unwrap(),
            ip: value(1).to_string(),
            fired: list(value(2)),
            scores: [pair(3), pair(4), pair(5)],
            reasons: list(value(6)),
            refused: words.get(7) == Some(&"refused"),
        }
    };
    output.lines().map(line).collect()
}

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

/// Replays a fixture and compares the verdicts with its `.expect` file.
/// `ARKGATE_BLESS=1` writes the file anew: read the difference before it
/// is committed.
fn run_with(name: &str, policy: &ir::Behavior) -> Vec<Line> {
    let input = std::fs::read_to_string(fixture(&format!("{name}.obs"))).unwrap();
    let output = replay(policy, 64, &input).unwrap();
    // The same text gives the same bytes.
    assert_eq!(replay(policy, 64, &input).unwrap(), output);
    let expect = fixture(&format!("{name}.expect"));
    if std::env::var_os("ARKGATE_BLESS").is_some() {
        std::fs::write(&expect, &output).unwrap();
    }
    let expected = std::fs::read_to_string(&expect).unwrap_or_default();
    assert!(expected == output, "{name}.expect differs from the replay");
    let lines = parse(&output);
    for line in &lines {
        assert!(!line.refused && line.scores.iter().all(|(score, _)| *score <= 1_000));
    }
    lines
}

fn run(name: &str) -> Vec<Line> {
    run_with(name, &policy())
}

/// How often each signal fired for one entity.
fn count(lines: &[Line], ip: &str) -> [usize; 3] {
    let of = |name: &str| {
        let mine = lines.iter().filter(|line| line.ip == ip);
        mine.filter(|line| line.fired.iter().any(|fired| fired == name))
            .count()
    };
    [of(SIGNALS[0]), of(SIGNALS[1]), of(SIGNALS[2])]
}

const AUTH: usize = 0;
const BOT: usize = 1;
const RECON: usize = 2;

fn highest(lines: &[Line], ip: &str, score: usize) -> (u16, u8) {
    let mine = lines.iter().filter(|line| line.ip == ip);
    let top = |pick: fn(&(u16, u8)) -> u16| mine.clone().map(|l| pick(&l.scores[score])).max();
    (
        top(|s| s.0).unwrap(),
        top(|s| u16::from(s.1)).unwrap() as u8,
    )
}

#[test]
fn every_fixture_has_a_test() {
    let mut names: Vec<String> = std::fs::read_dir(fixture(""))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    let tested = [
        "burst-fast",
        "burst-slow",
        "burst-too-slow",
        "decay",
        "enumeration",
        "hysteresis",
        "office",
        "office-typos",
        "stuffing",
        "time",
        "two-entities",
        "mixed-campaign",
    ];
    let expected: Vec<String> = (tested.iter())
        .flat_map(|name| [format!("{name}.expect"), format!("{name}.obs")])
        .collect();
    names.sort();
    let mut expected = expected;
    expected.sort();
    assert_eq!(names, expected);
}

/// Every `.obs` file in the fixture directory is the output of its seeded
/// generator, byte for byte. No clock and no OS randomness are involved.
#[test]
fn every_fixture_is_the_generated_traffic() {
    let mut names: Vec<String> = std::fs::read_dir(fixture(""))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .filter(|name| name.ends_with(".obs"))
        .map(|name| name.trim_end_matches(".obs").to_owned())
        .collect();
    names.sort();
    let mut expected: Vec<String> = FIXTURES.iter().map(|f| f.name.to_owned()).collect();
    expected.sort();
    assert_eq!(names, expected, "every fixture has a generator");
    for item in FIXTURES {
        let generated = (item.generate)(item.seed);
        let committed = std::fs::read_to_string(fixture(&format!("{}.obs", item.name))).unwrap();
        assert!(
            committed == generated,
            "{}.obs differs from its generator",
            item.name
        );
    }
}

/// Rewrites every generated fixture from its seed, and the `.expect` file
/// that the policy of that fixture gives it. Run it on purpose after a
/// change of a generator, then read the diff before committing:
/// `cargo test -p arkgate-behavior --lib rewrite_generated_fixtures -- --ignored`.
#[test]
#[ignore = "rewrites the generated fixtures on purpose"]
fn rewrite_generated_fixtures() {
    for item in FIXTURES {
        let input = (item.generate)(item.seed);
        std::fs::write(fixture(&format!("{}.obs", item.name)), &input).unwrap();
        let policy = if item.name == "hysteresis" {
            exact(125, 62)
        } else {
            policy()
        };
        let output = replay(&policy, 64, &input).unwrap();
        std::fs::write(fixture(&format!("{}.expect", item.name)), output).unwrap();
    }
}

#[test]
fn a_fast_burst_fires_once_and_reaches_no_stage() {
    let lines = run("burst-fast");
    // Once, at the tenth failure, and never the signal for many accounts.
    assert_eq!(count(&lines, "typist"), [1, 0, 0]);
    assert_eq!(lines[9].fired, ["auth-failure-burst"]);
    assert_eq!(highest(&lines, "typist", AUTH), (30, 0));
    assert!(lines.iter().all(|line| line.reasons.is_empty()));
}

#[test]
fn a_slow_burst_fires_in_every_bucket_and_climbs_the_stages() {
    let lines = run("burst-slow");
    let [burst, stuffing, enumeration] = count(&lines, "slow");
    assert_eq!((burst, stuffing, enumeration), (33, 0, 0));
    assert!(lines[..9].iter().all(|line| line.fired.is_empty()));
    let first = lines
        .iter()
        .position(|line| line.scores[AUTH].1 == 1)
        .unwrap();
    let second = lines
        .iter()
        .position(|line| line.scores[AUTH].1 == 2)
        .unwrap();
    assert_eq!((lines[first].t, lines[second].t), (4_000, 14_000));
    assert_eq!(lines[first].reasons, ["BHV_AUTH_SEEN"]);
    assert_eq!(lines[second].reasons, ["BHV_AUTH_HIGH"]);
    // The twin: one failure a minute never has ten in a window.
    let lines = run("burst-too-slow");
    assert_eq!(count(&lines, "patient"), [0, 0, 0]);
    assert_eq!(highest(&lines, "patient", AUTH), (0, 0));
}

#[test]
fn stuffing_fires_both_login_signals() {
    let lines = run("stuffing");
    assert_eq!(count(&lines, "stuffer"), [3, 2, 0]);
    assert_eq!(
        lines[9].fired,
        ["auth-failure-burst", "credential-stuffing"]
    );
    let last = lines.last().unwrap();
    assert_eq!(last.reasons, ["BHV_AUTH_SEEN", "BHV_BOT_SEEN"]);
    assert_eq!(last.scores[RECON], (0, 0));
}

#[test]
fn enumeration_needs_many_paths_and_the_right_status() {
    let lines = run("enumeration");
    assert_eq!(count(&lines, "scanner"), [0, 0, 6]);
    assert_eq!(highest(&lines, "scanner", RECON).1, 1);
    assert_eq!(highest(&lines, "scanner", BOT).1, 1);
    assert_eq!(highest(&lines, "scanner", AUTH), (0, 0));
    // One path many times, ten paths many times, and another status.
    for twin in ["crawler", "deadlinks", "forbidden"] {
        assert_eq!(count(&lines, twin), [0, 0, 0], "{twin}");
        assert_eq!(highest(&lines, twin, RECON), (0, 0), "{twin}");
        assert!(lines.iter().filter(|line| line.ip == twin).count() >= 40);
    }
}

#[test]
fn an_office_with_few_typing_errors_fires_nothing() {
    let lines = run("office");
    assert_eq!(lines.len(), 156);
    assert_eq!(count(&lines, "office"), [0, 0, 0]);
    assert!(lines.iter().all(|line| line.scores == [(0, 0); 3]));
}

/// A known false positive of stage 1. `credential-stuffing` counts failures
/// and their accounts and does not look at the 150 successes beside them.
#[test]
fn an_office_with_many_typing_errors_looks_like_stuffing() {
    let lines = run("office-typos");
    assert_eq!(count(&lines, "office"), [0, 4, 0]);
    assert_eq!(highest(&lines, "office", BOT), (135, 1));
    assert_eq!(highest(&lines, "office", AUTH), (135, 0));
}

#[test]
fn a_score_decays_and_its_stage_ends() {
    let lines = run("decay");
    let quiet = &lines[36..];
    assert!(quiet.iter().all(|line| line.fired.is_empty()));
    // Never up again without a firing, and down to no stage at 50.
    assert!(
        quiet
            .windows(2)
            .all(|pair| pair[1].scores[AUTH].0 <= pair[0].scores[AUTH].0)
    );
    assert_eq!(lines[35].scores[AUTH].1, 1);
    for line in quiet {
        let (score, stage) = line.scores[AUTH];
        assert_eq!(stage, u8::from(score > 50), "{line:?}");
        assert_eq!(line.reasons.is_empty(), stage == 0);
    }
    assert!(quiet.iter().any(|line| line.scores[AUTH].1 == 1));
    assert_eq!(lines.last().unwrap().scores[AUTH], (0, 0));
}

#[test]
fn a_stage_enters_and_leaves_at_the_exact_thresholds() {
    let lines = run_with("hysteresis", &exact(125, 62));
    let edge: Vec<(u16, u8)> = (lines.iter().filter(|line| line.ip == "edge"))
        .map(|line| line.scores[AUTH])
        .collect();
    assert_eq!(edge, [(50, 0), (125, 1), (65, 1), (62, 0)]);
    assert_eq!(highest(&lines, "under", AUTH), (100, 0));
    // One more in `enter` and 125 is not enough. One less in `leave` and 62
    // is not low enough.
    let input = std::fs::read_to_string(fixture("hysteresis.obs")).unwrap();
    let stages = |policy: &ir::Behavior| -> Vec<u8> {
        let lines = parse(&replay(policy, 64, &input).unwrap());
        let edge = lines.iter().filter(|line| line.ip == "edge");
        edge.map(|line| line.scores[AUTH].1).collect()
    };
    assert_eq!(stages(&exact(126, 62)), [0, 0, 0, 0]);
    assert_eq!(stages(&exact(125, 61)), [0, 1, 1, 1]);
}

#[test]
fn time_that_jumps_or_goes_back_only_moves_forward() {
    let lines = run("time");
    assert_eq!(count(&lines, "jumper"), [1, 0, 0]);
    // Nine before the jump are forgotten, nine with old ticks count now.
    assert!(lines[..18].iter().all(|line| line.fired.is_empty()));
    assert_eq!(
        (lines[18].t, &lines[18].fired[..]),
        (13, &["auth-failure-burst".to_string()][..])
    );
    assert_eq!(lines.last().unwrap().t, u32::MAX);
}

#[test]
fn two_entities_do_not_see_each_other() {
    let lines = run("two-entities");
    assert_eq!(count(&lines, "stuffer"), [2, 1, 0]);
    assert_eq!(count(&lines, "user"), [0, 0, 0]);
    assert_eq!(highest(&lines, "user", AUTH), (0, 0));
    // Each alone gives the lines that it gave between the other's.
    let input = std::fs::read_to_string(fixture("two-entities.obs")).unwrap();
    for ip in ["stuffer", "user"] {
        let word = format!(" ip={ip} ");
        let alone: Vec<&str> = input.lines().filter(|line| line.contains(&word)).collect();
        let alone = parse(&replay(&policy(), 64, &alone.join("\n")).unwrap());
        let mixed: Vec<Line> = lines.iter().filter(|line| line.ip == ip).cloned().collect();
        assert_eq!(alone, mixed, "{ip}");
    }
}

#[test]
fn a_mixed_campaign_keeps_the_office_silent() {
    let lines = run("mixed-campaign");
    assert_eq!(count(&lines, "office"), [0, 0, 0]);
    assert!(
        lines
            .iter()
            .filter(|line| line.ip == "office")
            .all(|line| line.scores == [(0, 0); 3] && line.reasons.is_empty())
    );
    assert_eq!(count(&lines, "stuffer"), [1, 1, 0]);
    let stuffer = lines
        .iter()
        .find(|line| line.ip == "stuffer" && !line.fired.is_empty());
    assert_eq!(
        stuffer.unwrap().fired,
        ["auth-failure-burst", "credential-stuffing"]
    );
    assert_eq!(count(&lines, "scanner"), [0, 0, 1]);
    let scanner = lines
        .iter()
        .find(|line| line.ip == "scanner" && !line.fired.is_empty());
    assert_eq!(scanner.unwrap().fired, ["enumeration"]);
}

#[test]
fn a_text_that_is_not_a_replay_is_refused_with_its_line() {
    for (input, message) in [
        ("t=1 ip=a", "line 1: t, ip and status are required"),
        (
            "# fine\n\nt=1 ip=a status=200 role=admin",
            "line 3: role is login or api",
        ),
        ("t=1 ip=a status=200 device=x", "line 1: unknown word"),
        ("t=1 ip=a status=200 token=yes", "line 1: unknown word"),
        ("t=-1 ip=a status=200", "line 1: not a number"),
        ("t=4294967296 ip=a status=200", "line 1: not a number"),
        ("t=1 ip=a status=70000", "line 1: status"),
        ("t=1 ip=a status", "line 1: not key=value"),
        ("t=1 ip= status=200", "line 1: a value has 1 to 64 bytes"),
        (
            "t=1 ip=a status=200 times=0",
            "line 1: times is from 1 to 100000",
        ),
        (
            "t=1 ip=a status=200 times=100001",
            "line 1: times is from 1 to 100000",
        ),
    ] {
        assert_eq!(
            replay(&policy(), 8, input),
            Err(message.to_string()),
            "{input}"
        );
    }
    let long = format!("t=1 ip={} status=200", "a".repeat(65));
    assert!(replay(&policy(), 8, &long).is_err());
    assert_eq!(replay(&policy(), 8, "# nothing\n").unwrap(), "");
    // A token that the proxy refused is a failed login on any route.
    let out = replay(&policy(), 8, "t=1 ip=a status=401 token=refused times=10").unwrap();
    assert_eq!(count(&parse(&out), "a"), [1, 0, 0]);
    // A `401` on a route that is no login route is not.
    let out = replay(&policy(), 8, "t=1 ip=a status=401 role=api times=10").unwrap();
    assert_eq!(count(&parse(&out), "a"), [0, 0, 0]);
}
