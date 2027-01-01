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
        entities: ir::BehaviorEntities::default(),
        order: None,
        global: false,
        routes: Vec::new(),
    }
}

/// The three signals with the defaults of the design and the weights of its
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

/// The three signals of an object route with their defaults, and stages
/// that only record. The policy of the fixture `objects`.
pub(crate) fn objects() -> ir::Behavior {
    use ir::BehaviorScoreId::*;
    use ir::BehaviorSignalId::*;
    block(
        vec![
            signal(SequentialId, 3_000, 8, None, 60),
            signal(ObjectProbing, 3_000, 20, Some(10), 50),
            signal(ObjectSpread, 3_000, 50, Some(40), 40),
        ],
        vec![
            score(Bot, 6_000, &[(100, 40, "BHV_BOT_SEEN")]),
            score(Recon, 6_000, &[(100, 40, "BHV_RECON_SEEN")]),
        ],
    )
}

/// The policy of the fixtures `networks` and `subjects`: the
/// address, its network with the default factor and the subject of the
/// token, with the defaults of the signals.
pub(crate) fn kinds() -> ir::Behavior {
    use ir::BehaviorScoreId::*;
    use ir::BehaviorSignalId::*;
    let mut policy = block(
        vec![
            signal(Enumeration, 3_000, 20, Some(15), 50),
            signal(IdentityChange, 36_000, 8, Some(8), 70),
        ],
        vec![
            score(Auth, 6_000, &[(30, 10, "BHV_AUTH_SEEN")]),
            score(Bot, 6_000, &[(100, 40, "BHV_BOT_SEEN")]),
            score(Recon, 6_000, &[(20, 10, "BHV_RECON_SEEN")]),
        ],
    );
    policy.entities = ir::BehaviorEntities {
        ip: true,
        network: Some(4),
        subject: true,
    };
    policy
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
    /// `ip`, `net` or `sub`: whose line it is.
    kind: String,
    /// The label of that client.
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
            kind: words[1].split_once('=').unwrap().0.to_string(),
            ip: value(1).to_string(),
            fired: list(value(2)),
            scores: [pair(3), pair(4), pair(5)],
            reasons: list(value(6)),
            refused: words.get(7) == Some(&"refused"),
        }
    };
    output.lines().map(line).collect()
}

/// The policy of the fixture `order`: a shop of seven routes.
/// By their place: 0 home, 1 catalog, 2 item, 3 cart, 4 checkout, 5 account
/// and 6 export. A visit starts at home or in the catalog, and a pause of
/// ten minutes ends it.
pub(crate) fn ordered() -> ir::Behavior {
    use ir::BehaviorScoreId::Bot;
    let set = |places: &[u8]| places.iter().fold(0u64, |all, place| all | (1 << place));
    let mut policy = block(
        vec![signal(
            ir::BehaviorSignalId::UnusualOrder,
            6_000,
            5,
            None,
            40,
        )],
        vec![score(Bot, 6_000, &[(30, 10, "BHV_BOT_SEEN")])],
    );
    policy.order = Some(ir::BehaviorOrder {
        gap_ticks: 6_000,
        routes: (0..7).collect(),
        first: set(&[0, 1]),
        after: vec![
            set(&[1, 5]),
            set(&[1, 2]),
            set(&[1, 2, 3]),
            set(&[1, 4]),
            set(&[0]),
            set(&[5, 6]),
            0,
        ],
        mark: 0x0086,
    });
    policy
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

/// The same for the three signals of an object route.
fn count_objects(lines: &[Line], ip: &str) -> [usize; 3] {
    let of = |name: &str| {
        let mine = lines.iter().filter(|line| line.ip == ip);
        mine.filter(|line| line.fired.iter().any(|fired| fired == name))
            .count()
    };
    [of(SIGNALS[3]), of(SIGNALS[4]), of(SIGNALS[5])]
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
        "objects",
        "networks",
        "subjects",
        "order",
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
        let policy = match item.name {
            "hysteresis" => exact(125, 62),
            "objects" => objects(),
            "networks" | "subjects" => kinds(),
            "order" => ordered(),
            _ => policy(),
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
fn a_walk_a_probe_and_a_scrape_fire_and_their_twins_do_not() {
    let lines = run_with("objects", &objects());
    // A signal fires once in a bucket of its window. The walker is seen at
    // the ninth request, which is eight steps of one, and again in the
    // next bucket, where 50 objects of 40 IDs are a spread as well.
    assert_eq!(count_objects(&lines, "walker"), [2, 0, 2]);
    let first = lines.iter().position(|line| !line.fired.is_empty());
    assert_eq!(first, Some(8));
    assert_eq!(lines[8].fired, ["sequential-id"]);
    assert_eq!(lines[50].fired, ["sequential-id", "object-spread"]);
    assert_eq!(lines[50].reasons, ["BHV_BOT_SEEN"]);
    assert_eq!(highest(&lines, "walker", BOT), (128, 1));
    assert_eq!(highest(&lines, "walker", RECON), (88, 0));

    // The prober: at the twentieth refusal, and only for `recon`.
    assert_eq!(count_objects(&lines, "prober"), [0, 1, 0]);
    let mine: Vec<&Line> = lines.iter().filter(|line| line.ip == "prober").collect();
    assert_eq!(
        mine.iter().position(|line| !line.fired.is_empty()),
        Some(19)
    );
    assert_eq!(highest(&lines, "prober", RECON), (25, 0));
    assert_eq!(highest(&lines, "prober", BOT), (0, 0));

    // The scraper: at the fiftieth object, and only for `bot`.
    assert_eq!(count_objects(&lines, "scraper"), [0, 0, 2]);
    let mine: Vec<&Line> = lines.iter().filter(|line| line.ip == "scraper").collect();
    assert_eq!(
        mine.iter().position(|line| !line.fired.is_empty()),
        Some(49)
    );
    assert_eq!(highest(&lines, "scraper", BOT), (49, 0));
    assert_eq!(highest(&lines, "scraper", RECON), (0, 0));

    for twin in [
        "owner",
        "pager",
        "bookmark",
        "elsewhere",
        "broken",
        "dashboard",
    ] {
        assert_eq!(count_objects(&lines, twin), [0, 0, 0], "{twin}");
        assert_eq!(count(&lines, twin), [0, 0, 0], "{twin}");
        assert_eq!(highest(&lines, twin, BOT), (0, 0), "{twin}");
        assert_eq!(highest(&lines, twin, RECON), (0, 0), "{twin}");
        assert!(lines.iter().filter(|line| line.ip == twin).count() >= 12);
    }
    // No signal of a login or of a missing path fired for anyone.
    for line in &lines {
        assert!(line.scores[AUTH] == (0, 0), "{line:?}");
    }
}

#[test]
fn the_id_of_a_replay_counts_up_names_itself_or_stays() {
    // `7+` is 7, 8, 9 and so on: nine of them are a walk.
    let out = replay(
        &objects(),
        8,
        "t=1 ip=a status=200 role=object id=7+ times=9",
    );
    assert_eq!(count_objects(&parse(&out.unwrap()), "a"), [1, 0, 0]);
    // The same number nine times is no walk, and neither is a name.
    for id in ["7", "seven", "seven*", "18446744073709551615+"] {
        let line = format!("t=1 ip=a status=200 role=object id={id} times=9");
        let out = replay(&objects(), 8, &line).unwrap();
        assert_eq!(count_objects(&parse(&out), "a"), [0, 0, 0], "{id}");
    }
    // An ID on a route that names no object is not read.
    for role in ["role=api", "role=login", ""] {
        let line = format!("t=1 ip=a status=200 {role} id=7+ times=9");
        let out = replay(&objects(), 8, &line).unwrap();
        assert_eq!(count_objects(&parse(&out), "a"), [0, 0, 0], "{role}");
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
            "line 3: role is login, api or object",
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

/// The lines of one client of a kind, and how often a signal fired there.
fn of_kind<'a>(lines: &'a [Line], kind: &str, label: &str) -> Vec<&'a Line> {
    let mine = |line: &&Line| line.kind == kind && line.ip == label;
    lines.iter().filter(mine).collect()
}

fn fired(lines: &[&Line], signal: &str) -> usize {
    let has = |line: &&&Line| line.fired.iter().any(|name| name == signal);
    lines.iter().filter(has).count()
}

#[test]
fn a_scan_that_changes_its_address_is_seen_as_its_network() {
    let lines = run_with("networks", &kinds());
    // No address of the scanner is seen: three paths each.
    let addresses = of_kind(&lines, "ip", "rotator*");
    assert_eq!(addresses.len(), 90);
    assert!(addresses.iter().all(|line| line.fired.is_empty()));
    assert!(addresses.iter().all(|line| line.scores[RECON] == (0, 0)));
    // The network is, at its 80th answer and not before: 4 times 20.
    let network = of_kind(&lines, "net", "cloud");
    assert_eq!(network.len(), 90);
    let first = network.iter().position(|line| !line.fired.is_empty());
    assert_eq!(first, Some(79));
    assert_eq!(network[79].fired, ["enumeration"]);
    assert_eq!(network[79].reasons, ["BHV_RECON_SEEN"]);
    assert_eq!(fired(&network, "enumeration"), 1);

    // The campus, the network of one scanner and the one just under.
    for (twin, requests) in [("campus", 36), ("home", 30), ("almost", 70)] {
        let network = of_kind(&lines, "net", twin);
        assert_eq!(network.len(), requests, "{twin}");
        assert!(network.iter().all(|line| line.fired.is_empty()), "{twin}");
        assert!(
            network.iter().all(|line| line.scores[RECON] == (0, 0)),
            "{twin}"
        );
    }
    // The one address that scans alone is seen as an address.
    let loner = of_kind(&lines, "ip", "loner");
    assert_eq!(fired(&loner, "enumeration"), 1);
    assert_eq!(
        loner.iter().position(|line| !line.fired.is_empty()),
        Some(19)
    );
    // Without a network the same scan is 30 addresses and nothing more.
    let unnamed = of_kind(&lines, "ip", "unnamed*");
    assert_eq!(unnamed.len(), 90);
    assert!(unnamed.iter().all(|line| line.fired.is_empty()));
    assert!(!lines.iter().any(|line| line.kind == "sub"));
}

#[test]
fn an_account_from_many_networks_is_seen_and_a_traveller_is_not() {
    let lines = run_with("subjects", &kinds());
    let shared = of_kind(&lines, "sub", "shared");
    assert_eq!(shared.len(), 12);
    // Never before the eighth network. Two networks can share a bit of the
    // set, so the eighth or the one after it.
    let first = shared.iter().position(|line| !line.fired.is_empty());
    assert!(matches!(first, Some(7 | 8)), "{first:?}");
    let at = first.unwrap();
    assert_eq!(shared[at].fired, ["identity-change"]);
    assert_eq!(shared[at].reasons, ["BHV_AUTH_SEEN"]);
    assert_eq!(shared[at].scores[AUTH], (35, 1));
    // The signal is of a subject: no address and no network fired it.
    for line in lines.iter().filter(|line| line.kind != "sub") {
        assert!(line.fired.is_empty(), "{line:?}");
        assert_eq!(line.scores[AUTH], (0, 0), "{line:?}");
    }
    for (twin, requests) in [("traveller", 180), ("clerk", 600), ("roamer", 7)] {
        let subject = of_kind(&lines, "sub", twin);
        assert_eq!(subject.len(), requests, "{twin}");
        assert!(subject.iter().all(|line| line.fired.is_empty()), "{twin}");
        assert!(
            subject.iter().all(|line| line.scores[AUTH] == (0, 0)),
            "{twin}"
        );
    }
    // The guests have no token, so no line of a subject.
    assert_eq!(of_kind(&lines, "ip", "guest*").len(), 12);
    assert_eq!(lines.iter().filter(|line| line.kind == "sub").count(), 799);
}

#[test]
fn a_policy_that_counts_the_address_alone_ignores_the_other_words() {
    // The words `net` and `sub` are read and give no line of their own.
    let input = "t=1 ip=a net=n sub=s status=404 role=api path=/p* times=25";
    let plain = replay(&policy(), 8, input).unwrap();
    assert_eq!(plain.lines().count(), 25);
    assert!(plain.lines().all(|line| line.starts_with("t=1 ip=a ")));
    let without = replay(
        &policy(),
        8,
        "t=1 ip=a status=404 role=api path=/p* times=25",
    );
    assert_eq!(plain, without.unwrap());
    // With the three kinds each request has three lines, in this order.
    let all = replay(&kinds(), 8, input).unwrap();
    let kinds: Vec<&str> = all.lines().take(3).map(|l| &l[4..8]).collect();
    assert_eq!(kinds, ["ip=a", "net=", "sub="]);
    assert_eq!(all.lines().count(), 75);
}

#[test]
fn a_client_that_jumps_is_seen_and_the_people_of_the_shop_are_not() {
    let lines = run_with("order", &ordered());
    // The script asks for the checkout and the export in turns: no request
    // of it is in order. It fires at its fifth, then once in each bucket of
    // the window, with more behind it each time.
    let script = of_kind(&lines, "ip", "script");
    assert_eq!(script.len(), 30);
    let first = script.iter().position(|line| !line.fired.is_empty());
    assert_eq!(first, Some(4));
    assert_eq!(script[4].fired, ["unusual-order"]);
    assert_eq!(script[4].scores[BOT], (20, 0));
    assert_eq!(fired(&script, "unusual-order"), 3);
    assert_eq!(highest(&lines, "script", BOT).1, 1);
    assert_eq!(script.last().unwrap().reasons, ["BHV_BOT_SEEN"]);
    // Nobody else fires and nobody else has a score.
    let people = [
        ("shopper", 30),
        ("bookmark", 7),
        ("office", 45),
        ("short", 4),
        ("mostly", 17),
        ("returner", 4),
    ];
    for (name, requests) in people {
        let mine = of_kind(&lines, "ip", name);
        assert_eq!(mine.len(), requests, "{name}");
        assert!(mine.iter().all(|line| line.fired.is_empty()), "{name}");
        assert!(mine.iter().all(|line| line.scores[BOT] == (0, 0)), "{name}");
    }
    assert_eq!(lines.len(), 30 + 30 + 7 + 45 + 4 + 17 + 4);
}

#[test]
fn a_policy_without_an_order_does_not_read_the_route_of_a_line() {
    let input = "t=1 ip=a status=200 role=api route=4 times=20 step=10";
    let with = replay(&ordered(), 8, input).unwrap();
    assert!(with.contains("unusual-order"));
    let mut plain = ordered();
    plain.order = None;
    let without = replay(&plain, 8, input).unwrap();
    assert!(!without.contains("unusual-order"));
    // The word has a number of a route in it and nothing else.
    for bad in ["route=x", "route=65536", "route=-1"] {
        let line = format!("t=1 ip=a status=200 {bad}");
        assert!(replay(&ordered(), 8, &line).is_err(), "{bad}");
    }
}
