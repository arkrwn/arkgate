//! Tests for the example policies and the golden corpus.
//!
//! The examples in `examples/` must compile to the same hash in every format
//! and pass their embedded tests. Every file in `tests/corpus/valid` must
//! compile. Every file in `tests/corpus/invalid` must fail with a message
//! that contains the text in its `.expect` file.

use std::path::{Path, PathBuf};

use arkgate_config::model::Policy;
use arkgate_config::{ConfigError, Format, formats};
use arkgate_engine::CompiledPolicy;
use arkgate_policy::PolicyError;
use arkgate_policy::compile::compile;
use arkgate_policy::hash::policy_hash;
use arkgate_policy::selftest;

/// A fixed time before any exception in the examples expires.
const NOW: u64 = 1_800_000_000;

const EXAMPLES: [&str; 19] = [
    "rule-packs",
    "traps",
    "auth-login",
    "admin-geo-ua",
    "search",
    "flow-checkout",
    "flow-login-code",
    "behavior-kinds",
    "behavior-order",
    "behavior-fleet",
    "behavior-exploration",
    "scoring-campaign",
    "scoring-ladder",
    "scoring-rhythm",
    "scoring-challenge",
    "agents",
    "behavior-given",
    "behavior-shapes",
    "behavior-prompts",
];
const EXTENSIONS: [&str; 3] = ["kdl", "json", "toml"];

fn repository() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("the repository root exists")
}

/// Parses and compiles a file. Returns every problem as one string on failure.
fn load(path: &Path) -> Result<(Policy, CompiledPolicy), String> {
    let extension = path.extension().and_then(|e| e.to_str()).unwrap_or("");
    let format = Format::from_extension(extension).map_err(|error| error.to_string())?;
    let input = std::fs::read_to_string(path).map_err(|error| error.to_string())?;
    let policy = formats::parse(format, &input).map_err(|error| match error {
        ConfigError::Invalid {
            message,
            line: Some(line),
            ..
        } => format!("line {line}: {message}"),
        other => other.to_string(),
    })?;
    let base_dir = path.parent().expect("the file has a parent directory");
    match compile(&policy, base_dir) {
        Ok(compiled) => Ok((policy, compiled)),
        Err(PolicyError::Invalid(diagnostics)) => Err(diagnostics
            .iter()
            .map(|d| format!("{}: {}", d.location, d.message))
            .collect::<Vec<_>>()
            .join("\n")),
        Err(other) => Err(other.to_string()),
    }
}

fn files_in(directory: &Path) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = std::fs::read_dir(directory)
        .unwrap_or_else(|error| panic!("cannot read {}: {error}", directory.display()))
        .map(|entry| entry.expect("directory entry is readable").path())
        .filter(|path| {
            path.extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| EXTENSIONS.contains(&e))
        })
        .collect();
    files.sort();
    files
}

#[test]
fn every_example_exists_in_every_format() {
    let examples = repository().join("examples");
    for name in EXAMPLES {
        for extension in EXTENSIONS {
            let path = examples.join(format!("{name}.{extension}"));
            assert!(path.is_file(), "{} is missing", path.display());
        }
    }
    assert_eq!(
        files_in(&examples).len(),
        EXAMPLES.len() * EXTENSIONS.len(),
        "an example file is not covered by this test"
    );
}

#[test]
fn every_format_of_an_example_compiles_to_the_same_hash() {
    let examples = repository().join("examples");
    let mut hashes = Vec::new();
    for name in EXAMPLES {
        let per_format: Vec<String> = EXTENSIONS
            .iter()
            .map(|extension| {
                let path = examples.join(format!("{name}.{extension}"));
                let (_, compiled) =
                    load(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()));
                policy_hash(&compiled).unwrap()
            })
            .collect();
        assert_eq!(per_format[0], per_format[1], "{name}: kdl and json differ");
        assert_eq!(per_format[0], per_format[2], "{name}: kdl and toml differ");
        hashes.push(per_format[0].clone());
    }
    hashes.sort();
    hashes.dedup();
    assert_eq!(hashes.len(), EXAMPLES.len(), "two examples share a hash");
}

#[test]
fn every_format_of_an_example_holds_the_same_model() {
    let examples = repository().join("examples");
    for name in EXAMPLES {
        let models: Vec<Policy> = EXTENSIONS
            .iter()
            .map(|extension| {
                load(&examples.join(format!("{name}.{extension}")))
                    .unwrap()
                    .0
            })
            .collect();
        assert_eq!(models[0], models[1], "{name}: kdl and json differ");
        assert_eq!(models[0], models[2], "{name}: kdl and toml differ");
    }
}

#[test]
fn every_example_passes_its_embedded_tests() {
    let examples = repository().join("examples");
    for name in EXAMPLES {
        for extension in EXTENSIONS {
            let path = examples.join(format!("{name}.{extension}"));
            let (policy, compiled) = load(&path).unwrap();
            assert!(
                !policy.tests.is_empty(),
                "{} has no embedded tests",
                path.display()
            );
            if let Err(error) = selftest::run(&compiled, &policy.tests, NOW) {
                panic!("{}: {error:?}", path.display());
            }
        }
    }
}

#[test]
fn valid_corpus_compiles() {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/corpus/valid");
    let files = files_in(&directory);
    assert!(files.len() >= 10, "found only {} valid files", files.len());
    for path in files {
        if let Err(error) = load(&path) {
            panic!("{} should be valid:\n{error}", path.display());
        }
    }
}

#[test]
fn invalid_corpus_is_rejected_with_the_expected_message() {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/corpus/invalid");
    let files = files_in(&directory);
    assert!(
        files.len() >= 10,
        "found only {} invalid files",
        files.len()
    );
    for path in files {
        let mut expect_path = path.clone().into_os_string();
        expect_path.push(".expect");
        let expected = std::fs::read_to_string(&expect_path)
            .unwrap_or_else(|_| panic!("{} has no .expect file", path.display()));
        let expected = expected.trim();
        assert!(
            !expected.is_empty(),
            "{} has an empty .expect file",
            path.display()
        );
        match load(&path) {
            Ok(_) => panic!("{} should be invalid", path.display()),
            Err(message) => assert!(
                message.contains(expected),
                "{}\nexpected a message containing: {expected}\nactual message:\n{message}",
                path.display()
            ),
        }
    }
}

/// The hash of every example and of every valid corpus file, as computed
/// before the `behavior` block existed. A policy without the block must
/// compile to the same bytes for ever: its hash is what a snapshot signs.
const PINNED: [(&str, &str); 22] = [
    (
        "admin-geo-ua.json",
        "2f7903340117d6b6cea060c426e2fdbfee093b2d47aff309af095aaa1f7202a6",
    ),
    (
        "admin-geo-ua.kdl",
        "2f7903340117d6b6cea060c426e2fdbfee093b2d47aff309af095aaa1f7202a6",
    ),
    (
        "admin-geo-ua.toml",
        "2f7903340117d6b6cea060c426e2fdbfee093b2d47aff309af095aaa1f7202a6",
    ),
    (
        "auth-login.json",
        "0069c891fc07707defc68b8eb9c8c2256814be01c7ae8e625e86d79c0c02e1a2",
    ),
    (
        "auth-login.kdl",
        "0069c891fc07707defc68b8eb9c8c2256814be01c7ae8e625e86d79c0c02e1a2",
    ),
    (
        "auth-login.toml",
        "0069c891fc07707defc68b8eb9c8c2256814be01c7ae8e625e86d79c0c02e1a2",
    ),
    (
        "search.json",
        "b239bf22830ebc9549c50f76b4d3e095559f44d6232adf19b6b958254a3c919b",
    ),
    (
        "search.kdl",
        "b239bf22830ebc9549c50f76b4d3e095559f44d6232adf19b6b958254a3c919b",
    ),
    (
        "search.toml",
        "b239bf22830ebc9549c50f76b4d3e095559f44d6232adf19b6b958254a3c919b",
    ),
    (
        "all-conditions.kdl",
        "02e136f95bc660c51761cf6bd83e4cec08c5815e6195dbeaf06a7721a06228a9",
    ),
    (
        "body-pass-policies.kdl",
        "a8e12d1b9718db63077cbd122ad6116996dcc0590849bda55cfaedef0f760786",
    ),
    (
        "comments-and-spacing.kdl",
        "fe06262da7231f2051091e0e812c635141ee565e2f912e1024c9428c37ba0d26",
    ),
    (
        "divert-default-strip.json",
        "f9c3c76d08d0dd5178f19b8f124ab9387b01ea40d8afa982d2ffc64c7518ad30",
    ),
    (
        "exception.toml",
        "16506bd7e66774b9a41b49e97127af9aaa5a36a7c620c3bb42a8295b21563beb",
    ),
    (
        "minimal.json",
        "ff18089269326d8c8c9a55bc36eb53afe0819f0a68bf51e9996be755c5eb6dc7",
    ),
    (
        "minimal.kdl",
        "ff18089269326d8c8c9a55bc36eb53afe0819f0a68bf51e9996be755c5eb6dc7",
    ),
    (
        "minimal.toml",
        "ff18089269326d8c8c9a55bc36eb53afe0819f0a68bf51e9996be755c5eb6dc7",
    ),
    (
        "rate-limit-all-keys.kdl",
        "f64d894b31d43aaf98c7940c3c4c172b60c5483f0875ab220d4003f438b856de",
    ),
    (
        "route-any-path-and-methods.kdl",
        "eec60f0dd6b1de01ac550e51c9e57c529d5a6abee6976463cacf5f494f08d06b",
    ),
    (
        "route-without-body.kdl",
        "f73e268d7f42f9f95566e724d0733d8e090e2ef3e0e14b4b9bd03b34f586c4b9",
    ),
    (
        "slashdash-disables-a-node.kdl",
        "ff18089269326d8c8c9a55bc36eb53afe0819f0a68bf51e9996be755c5eb6dc7",
    ),
    (
        "trust-forwarded-for.kdl",
        "bcc6aeae3c0c604bd69e18978d43a6b8333f82324fd87871b1b56c2f579eddd0",
    ),
];

#[test]
fn a_policy_without_a_behavior_block_keeps_its_hash() {
    let mut files = files_in(&repository().join("examples"));
    files.extend(files_in(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/corpus/valid"),
    ));
    let mut pinned = 0;
    for path in files {
        let name = path.file_name().and_then(|name| name.to_str()).unwrap();
        let Some((_, hash)) = PINNED.iter().find(|(file, _)| *file == name) else {
            continue;
        };
        let (policy, compiled) = load(&path).unwrap();
        assert!(policy.behavior.is_none() && compiled.behavior.is_none());
        assert_eq!(&policy_hash(&compiled).unwrap(), hash, "{name}");
        assert!(
            !serde_json::to_string(&compiled)
                .unwrap()
                .contains("behavior")
        );
        pinned += 1;
    }
    assert_eq!(pinned, PINNED.len(), "a pinned file is gone");
}

/// The pinned files have no flow either, and a compiled policy without one
/// does not mention the field: the design adds nothing to what they hash to.
#[test]
fn a_policy_without_a_flow_keeps_its_hash() {
    let mut files = files_in(&repository().join("examples"));
    files.extend(files_in(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/corpus/valid"),
    ));
    let mut pinned = 0;
    for path in files {
        let name = path.file_name().and_then(|name| name.to_str()).unwrap();
        let Some((_, hash)) = PINNED.iter().find(|(file, _)| *file == name) else {
            continue;
        };
        let (policy, compiled) = load(&path).unwrap();
        assert!(policy.flows.is_empty() && compiled.flows.is_empty());
        assert_eq!(&policy_hash(&compiled).unwrap(), hash, "{name}");
        assert!(!serde_json::to_string(&compiled).unwrap().contains("flows"));
        assert!(!serde_json::to_string(&policy).unwrap().contains("flows"));
        pinned += 1;
    }
    assert_eq!(pinned, PINNED.len(), "a pinned file is gone");
}

/// The example with a flow: in shadow, and with the shape that a ticket of
/// it is tied to. A build that computes another shape for the same steps
/// makes every ticket that clients hold unusable.
#[test]
fn the_flow_example_is_in_shadow_and_keeps_its_shape() {
    let examples = repository().join("examples");
    for extension in EXTENSIONS {
        let path = examples.join(format!("flow-checkout.{extension}"));
        let (policy, compiled) = load(&path).unwrap();
        assert_eq!(policy.flows.len(), 1);
        let [flow] = compiled.flows.as_slice() else {
            panic!("{} has not one flow", path.display());
        };
        assert_eq!(flow.id, "checkout");
        assert_eq!(flow.mode, arkgate_engine::decision::Mode::Shadow);
        assert_eq!((flow.expires_s, flow.status), (900, 403));
        assert_eq!(flow.steps.len(), 4);
        assert_eq!(flow.shape, 0x8afc_f21d, "{extension}");
        // Every step is a route of the example.
        for step in &flow.steps {
            assert!(compiled.routes.iter().any(|route| route.id == step.route));
        }
    }
}

/// The example of the third stage: in shadow, with the tries of
/// two steps in its shape, a budget, and a guard with one open route.
#[test]
fn the_login_example_counts_and_guards() {
    let examples = repository().join("examples");
    for extension in EXTENSIONS {
        let path = examples.join(format!("flow-login-code.{extension}"));
        let (policy, compiled) = load(&path).unwrap();
        assert_eq!(policy.flows.len(), 1);
        let [flow] = compiled.flows.as_slice() else {
            panic!("{} has not one flow", path.display());
        };
        assert_eq!(flow.id, "login-code");
        assert_eq!(flow.mode, arkgate_engine::decision::Mode::Shadow);
        assert_eq!((flow.expires_s, flow.budget), (600, Some(20)));
        assert!(!flow.global && !flow.store_refuses);
        let tries: Vec<_> = flow.steps.iter().map(|step| step.tries).collect();
        assert_eq!(tries, [None, Some(5), Some(3), None]);
        // The place of each count in the entry of a journey.
        assert_eq!(flow.tries_of(1), Some((0, 5)));
        assert_eq!(flow.tries_of(2), Some((1, 3)));
        assert_eq!(flow.tries_of(0), None);
        let [guard] = flow.guards.as_slice() else {
            panic!("{} has not one guard", path.display());
        };
        assert_eq!(guard.prefix, "/v1/login/");
        assert_eq!(guard.host.as_deref(), Some("id.example.com"));
        assert_eq!(guard.open, ["login-help"]);
        assert_eq!(flow.shape, 0xe592_b2d0, "{extension}");
    }
}

/// The example of the kinds of client: the address, its network
/// and the subject are counted, each has a score, and nothing is refused
/// because the scoring block is in shadow.
#[test]
fn the_behavior_example_counts_three_kinds_and_only_records() {
    use arkgate_engine::ir::BehaviorSignalId;
    let examples = repository().join("examples");
    for extension in EXTENSIONS {
        let path = examples.join(format!("behavior-kinds.{extension}"));
        let (_, compiled) = load(&path).unwrap();
        let behavior = compiled.behavior.as_ref().unwrap();
        assert_eq!(behavior.mode, arkgate_engine::decision::Mode::Shadow);
        let who = behavior.entities;
        assert_eq!((who.ip, who.network, who.subject), (true, Some(4), true));
        let change = behavior.signals.iter();
        let change: Vec<_> = change
            .filter(|signal| signal.id == BehaviorSignalId::IdentityChange)
            .collect();
        assert_eq!(change.len(), 1, "{extension}");
        assert_eq!(change[0].distinct, Some(8));
        let scoring = compiled.scoring.as_ref().unwrap();
        assert_eq!(scoring.mode, arkgate_engine::decision::Mode::Shadow);
        assert!(scoring.network.is_some_and(|network| network.whole));
        assert!(scoring.subject.is_some_and(|subject| subject.spares));
        assert_eq!((scoring.inputs.len(), scoring.stages.len()), (8, 2));
        // Every route says what the layer counts on it.
        assert!(compiled.routes.iter().all(|route| route.behavior.is_some()));
    }
}

/// The example of the usual order of the routes: a shop of eight
/// routes, of which seven have a place, the signal and its input, and
/// nothing is refused because both blocks are in shadow.
#[test]
fn the_order_example_names_the_walk_of_a_shop_and_only_records() {
    use arkgate_engine::ir::{BehaviorRole, BehaviorSignalId};
    let examples = repository().join("examples");
    for extension in EXTENSIONS {
        let path = examples.join(format!("behavior-order.{extension}"));
        let (policy, compiled) = load(&path).unwrap();
        let behavior = compiled.behavior.as_ref().unwrap();
        assert_eq!(behavior.mode, arkgate_engine::decision::Mode::Shadow);
        let order = behavior.order.as_ref().unwrap();
        assert_eq!(order.gap_ticks, 6_000);
        // Every route but the assets, by its position in the policy.
        assert_eq!(order.routes, [0, 1, 2, 3, 4, 5, 6], "{extension}");
        // A visit starts at home or in the catalog.
        assert_eq!(order.first, 0b11);
        // Only the account leads to the export, and the export to nothing.
        let leads: Vec<usize> = (0..7).filter(|at| order.after[*at] >> 6 & 1 == 1).collect();
        assert_eq!(leads, [5]);
        assert_eq!(order.after[6], 0);
        let signal = (behavior.signals.iter())
            .find(|signal| signal.id == BehaviorSignalId::UnusualOrder)
            .unwrap();
        assert_eq!((signal.window_ticks, signal.min_samples), (6_000, 5));
        // A route of the order is counted without a node of its own, and
        // the route that the order does not name is not.
        let role = |at: usize| compiled.routes[at].behavior.as_ref().map(|node| node.role);
        assert_eq!(role(0), Some(BehaviorRole::Api));
        assert_eq!(role(2), Some(BehaviorRole::Object));
        assert_eq!(role(7), None);
        let scoring = compiled.scoring.as_ref().unwrap();
        assert_eq!(scoring.mode, arkgate_engine::decision::Mode::Shadow);
        assert_eq!((scoring.inputs.len(), scoring.stages.len()), (3, 2));
        // No warning: every route of the order can be reached.
        let (_, warnings) =
            arkgate_policy::compile::compile_with_warnings(&policy, &examples).unwrap();
        assert!(warnings.is_empty(), "{warnings:#?}");
    }
}

/// The example for several proxies: both blocks for all replicas,
/// the thresholds of one proxy, and nothing refused because both blocks are
/// in shadow.
#[test]
fn the_fleet_example_shares_both_blocks_and_only_records() {
    let examples = repository().join("examples");
    let mut hashes = Vec::new();
    for extension in EXTENSIONS {
        let path = examples.join(format!("behavior-fleet.{extension}"));
        let (policy, compiled) = load(&path).unwrap();
        let behavior = compiled.behavior.as_ref().unwrap();
        assert_eq!(behavior.mode, arkgate_engine::decision::Mode::Shadow);
        assert!(behavior.global, "{extension}");
        assert_eq!(
            behavior.on_store_error,
            arkgate_engine::ir::BehaviorStoreError::Local
        );
        assert_eq!(behavior.signals.len(), 3);
        let scoring = compiled.scoring.as_ref().unwrap();
        assert_eq!(scoring.mode, arkgate_engine::decision::Mode::Shadow);
        assert!(scoring.global, "{extension}");
        assert_eq!((scoring.inputs.len(), scoring.stages.len()), (4, 2));
        let (_, warnings) =
            arkgate_policy::compile::compile_with_warnings(&policy, &examples).unwrap();
        assert!(warnings.is_empty(), "{warnings:#?}");
        hashes.push(policy_hash(&compiled).unwrap());
    }
    // The three forms are one policy, so replicas that read different
    // forms of it still count for each other.
    assert!(hashes.iter().all(|hash| *hash == hashes[0]));
}

/// The example for exploration: the four signals with their
/// defaults over the ten routes that the block counts, and nothing refused
/// because both blocks are in shadow.
#[test]
fn the_exploration_example_counts_ten_routes_and_only_records() {
    use arkgate_engine::ir::BehaviorSignalId::{
        AccessProbing, InputProbing, ParameterProbing, RouteSweep,
    };
    let examples = repository().join("examples");
    for extension in EXTENSIONS {
        let path = examples.join(format!("behavior-exploration.{extension}"));
        let (policy, compiled) = load(&path).unwrap();
        let behavior = compiled.behavior.as_ref().unwrap();
        assert_eq!(behavior.mode, arkgate_engine::decision::Mode::Shadow);
        // Every route but the last, by its position in the policy.
        assert_eq!(
            behavior.routes,
            (0..10).collect::<Vec<u16>>(),
            "{extension}"
        );
        assert!(compiled.routes[10].behavior.is_none());
        let found: Vec<_> = (behavior.signals.iter())
            .map(|s| (s.id, s.window_ticks, s.min_samples, s.distinct))
            .collect();
        // A sweep is three fifths of ten routes and eight at the least.
        assert_eq!(
            found,
            [
                (RouteSweep, 6_000, 16, Some(8)),
                (InputProbing, 3_000, 15, Some(3)),
                (AccessProbing, 3_000, 10, Some(6)),
                (ParameterProbing, 6_000, 40, Some(40)),
            ],
            "{extension}"
        );
        let scoring = compiled.scoring.as_ref().unwrap();
        assert_eq!(scoring.mode, arkgate_engine::decision::Mode::Shadow);
        assert_eq!((scoring.inputs.len(), scoring.stages.len()), (5, 2));
        let (_, warnings) =
            arkgate_policy::compile::compile_with_warnings(&policy, &examples).unwrap();
        assert!(warnings.is_empty(), "{warnings:#?}");
    }
}

/// The example for campaigns: the node with its defaults said
/// aloud, its input, and stages that an address alone reaches at its third
/// trap and an address of a campaign at its first.
#[test]
fn the_campaign_example_holds_an_address_of_a_campaign_at_its_first_trap() {
    use arkgate_engine::scoring::{ScoringAction, ScoringCampaign, ScoringInputId};
    let examples = repository().join("examples");
    for extension in EXTENSIONS {
        let path = examples.join(format!("scoring-campaign.{extension}"));
        let (policy, compiled) = load(&path).unwrap();
        let scoring = compiled.scoring.as_ref().unwrap();
        assert_eq!(scoring.mode, arkgate_engine::decision::Mode::Enforce);
        let campaign = scoring.campaign.unwrap();
        assert_eq!(
            (
                campaign.window_ticks,
                campaign.clients,
                campaign.min_samples,
                campaign.share
            ),
            (
                ScoringCampaign::DEFAULT_WINDOW_TICKS,
                ScoringCampaign::DEFAULT_CLIENTS,
                ScoringCampaign::DEFAULT_SAMPLES,
                ScoringCampaign::DEFAULT_SHARE
            ),
            "{extension}"
        );
        let weight = |id| {
            let input = scoring.inputs.iter().find(|input| input.id == id);
            u16::from(input.unwrap().weight)
        };
        let (trap, of_campaign) = (
            weight(ScoringInputId::Trap),
            weight(ScoringInputId::Campaign),
        );
        let hold = scoring.stages.last().unwrap();
        assert!(matches!(
            hold.action,
            ScoringAction::Block { status: 429, .. }
        ));
        // Two traps are below the stage and three reach it, and one trap
        // of a campaign reaches it alone.
        assert!(2 * trap < hold.enter && 3 * trap >= hold.enter);
        assert!(trap + of_campaign >= hold.enter);
        let (_, warnings) =
            arkgate_policy::compile::compile_with_warnings(&policy, &examples).unwrap();
        assert!(warnings.is_empty(), "{warnings:#?}");
    }
}

/// The example for the ladder: four steps in the order of how
/// much each tells the client, and the input that brings a client that
/// goes on from the step that answers to the one that refuses.
#[test]
fn the_ladder_example_has_its_steps_in_order_and_a_way_to_the_last() {
    use arkgate_engine::scoring::{ScoringAction, ScoringInputId};
    let examples = repository().join("examples");
    for extension in EXTENSIONS {
        let path = examples.join(format!("scoring-ladder.{extension}"));
        let (policy, compiled) = load(&path).unwrap();
        let scoring = compiled.scoring.as_ref().unwrap();
        assert_eq!(scoring.mode, arkgate_engine::decision::Mode::Enforce);
        let names: Vec<_> = scoring.stages.iter().map(|s| s.action.name()).collect();
        assert_eq!(names, ["detect", "slow", "respond", "block"], "{extension}");
        let [_, slow, answer, hold] = scoring.stages.as_slice() else {
            panic!("{extension}");
        };
        let waits = ScoringAction::Slow {
            delay_ms: 2_000,
            jitter_ms: 1_000,
            hold_ticks: 6_000,
        };
        assert_eq!(slow.action, waits, "{extension}");
        let ScoringAction::Respond {
            status: 200,
            body,
            content_type,
            hold_ticks: 18_000,
        } = &answer.action
        else {
            panic!("{extension}: {:?}", answer.action);
        };
        assert_eq!(body, "{\"items\":[],\"next\":null}");
        assert_eq!(content_type.as_deref(), Some("application/json"));
        assert!(matches!(
            hold.action,
            ScoringAction::Block {
                status: 429,
                hold_ticks: 36_000
            }
        ));
        // What the example says of itself: a client at the step that
        // answers reaches the refusal after 48 more requests at the most.
        let persistence = scoring
            .inputs
            .iter()
            .find(|input| input.id == ScoringInputId::Persistence)
            .unwrap();
        let steps = (hold.enter - answer.enter).div_ceil(u16::from(persistence.weight));
        assert_eq!(steps, 48, "{extension}");
        let (_, warnings) =
            arkgate_policy::compile::compile_with_warnings(&policy, &examples).unwrap();
        assert!(warnings.is_empty(), "{warnings:#?}");
    }
}

/// The example for a rhythm: the node with its defaults written
/// out, and weights with which a client that thinks between its requests
/// reaches the stage one trap sooner, and never by its rhythm alone.
#[test]
fn the_rhythm_example_holds_a_client_that_thinks_one_trap_sooner() {
    use arkgate_engine::scoring::{ScoringAction, ScoringInputId, ScoringRhythm};
    let examples = repository().join("examples");
    for extension in EXTENSIONS {
        let path = examples.join(format!("scoring-rhythm.{extension}"));
        let (policy, compiled) = load(&path).unwrap();
        let scoring = compiled.scoring.as_ref().unwrap();
        assert_eq!(scoring.mode, arkgate_engine::decision::Mode::Enforce);
        assert_eq!(
            scoring.rhythm,
            Some(ScoringRhythm {
                run: ScoringRhythm::DEFAULT_RUN,
                pause_ms: ScoringRhythm::DEFAULT_PAUSE_MS,
                idle_ms: ScoringRhythm::DEFAULT_IDLE_MS,
                spread: ScoringRhythm::DEFAULT_SPREAD,
            }),
            "{extension}"
        );
        let weight = |id| {
            let input = scoring.inputs.iter().find(|input| input.id == id);
            u16::from(input.unwrap().weight)
        };
        let (trap, of_rhythm) = (weight(ScoringInputId::Trap), weight(ScoringInputId::Rhythm));
        let hold = scoring.stages.last().unwrap();
        assert!(matches!(hold.action, ScoringAction::Slow { .. }));
        // Two traps are below the stage and three reach it. With the
        // rhythm two reach it, and one does not.
        assert!(2 * trap < hold.enter && 3 * trap >= hold.enter);
        assert!(2 * (trap + of_rhythm) >= hold.enter && trap + of_rhythm < hold.enter);
        let (_, warnings) =
            arkgate_policy::compile::compile_with_warnings(&policy, &examples).unwrap();
        assert!(warnings.is_empty(), "{warnings:#?}");
    }
}

/// The example for work: the first step with its defaults
/// written out, a second that asks for sixteen times as much, a refusal
/// above them, and the input that brings a client there that does not do
/// the work.
#[test]
fn the_work_example_asks_for_more_on_each_step() {
    use arkgate_engine::scoring::{Scoring, ScoringAction, ScoringInputId};
    let examples = repository().join("examples");
    for extension in EXTENSIONS {
        let path = examples.join(format!("scoring-challenge.{extension}"));
        let (policy, compiled) = load(&path).unwrap();
        let scoring = compiled.scoring.as_ref().unwrap();
        assert_eq!(scoring.mode, arkgate_engine::decision::Mode::Enforce);
        assert!(scoring.asks_work());
        let [first, second, last] = scoring.stages.as_slice() else {
            panic!("{extension}");
        };
        let usual = ScoringAction::Challenge {
            bits: Scoring::DEFAULT_WORK_BITS,
            valid_secs: Scoring::DEFAULT_WORK_VALID_SECS,
            status: 429,
            hold_ticks: 6_000,
        };
        assert_eq!(first.action, usual, "{extension}");
        let more = ScoringAction::Challenge {
            bits: Scoring::DEFAULT_WORK_BITS + 4,
            valid_secs: Scoring::DEFAULT_WORK_VALID_SECS,
            status: 429,
            hold_ticks: 18_000,
        };
        assert_eq!(second.action, more, "{extension}");
        assert!(matches!(last.action, ScoringAction::Block { .. }));
        // A client that is asked and never works climbs by what it sends.
        let persistence = scoring
            .inputs
            .iter()
            .find(|input| input.id == ScoringInputId::Persistence);
        assert_eq!(persistence.unwrap().weight, 5, "{extension}");
        let (_, warnings) =
            arkgate_policy::compile::compile_with_warnings(&policy, &examples).unwrap();
        assert!(warnings.is_empty(), "{warnings:#?}");
    }
}

/// The example of the prompts, in each of its three forms: the
/// node with its budgets, its session and its mark, the route that takes
/// a prompt, and the four inputs of the score.
#[test]
fn the_prompts_example_reads_a_chat_route_and_looks_for_one_mark() {
    use arkgate_engine::given::{Holder, Step};
    use arkgate_engine::scoring::ScoringInputId;
    let examples = repository().join("examples");
    for extension in EXTENSIONS {
        let path = examples.join(format!("behavior-prompts.{extension}"));
        let (policy, compiled) = load(&path).unwrap();
        let prompts = compiled.prompts.as_ref().unwrap();
        assert_eq!(prompts.keep_ticks, 18_000, "{extension}");
        assert_eq!(
            (prompts.tries, prompts.window_ticks),
            (8, 600),
            "{extension}"
        );
        assert_eq!(
            (prompts.asked, prompts.answered),
            (200_000, 2_000_000),
            "{extension}"
        );
        assert!(prompts.refuse && prompts.cut, "{extension}");
        assert_eq!(
            prompts.holder,
            Some(Holder::Cookie("session".into())),
            "{extension}"
        );
        assert_eq!(prompts.marks, ["kept-apart-7f3a9c41d2e8"], "{extension}");
        // The route by its place in the policy, and no other.
        assert_eq!(prompts.routes.len(), 1, "{extension}");
        let chat = compiled.routes.iter().position(|route| route.id == "chat");
        let taken = prompts.route(chat.unwrap()).unwrap();
        let key = |text: &str| Step::Key(text.into());
        assert_eq!(
            taken.prompt,
            [
                vec![key("messages"), Step::Any, key("content")],
                vec![
                    key("messages"),
                    Step::Any,
                    key("content"),
                    Step::Any,
                    key("text")
                ],
            ],
            "{extension}"
        );
        assert_eq!(
            taken.answer,
            [vec![
                key("choices"),
                Step::Any,
                key("delta"),
                key("content")
            ]],
            "{extension}"
        );
        let scoring = compiled.scoring.as_ref().unwrap();
        for id in [
            ScoringInputId::PromptInjected,
            ScoringInputId::PromptVaried,
            ScoringInputId::PromptOver,
            ScoringInputId::PromptLeaked,
        ] {
            assert!(
                scoring.inputs.iter().any(|input| input.id == id),
                "{extension}"
            );
        }
        let (_, warnings) =
            arkgate_policy::compile::compile_with_warnings(&policy, &examples).unwrap();
        assert!(warnings.is_empty(), "{warnings:#?}");
    }
}

/// The example of the shapes, in each of its three forms: the
/// node with its header, its session and its list, and the three inputs
/// of the score.
#[test]
fn the_shapes_example_follows_a_session_and_lists_two_shapes() {
    use arkgate_engine::given::Holder;
    use arkgate_engine::scoring::ScoringInputId;
    let examples = repository().join("examples");
    for extension in EXTENSIONS {
        let path = examples.join(format!("behavior-shapes.{extension}"));
        let (policy, compiled) = load(&path).unwrap();
        let shapes = compiled.shapes.as_ref().unwrap();
        assert_eq!(shapes.keep_ticks, 36_000, "{extension}");
        assert_eq!((shapes.many, shapes.share), (50, 5), "{extension}");
        assert_eq!(
            shapes.header.as_deref(),
            Some("x-client-shape"),
            "{extension}"
        );
        assert_eq!(
            shapes.holder,
            Some(Holder::Cookie("session".into())),
            "{extension}"
        );
        assert_eq!(
            shapes.listed,
            ["3f9a0c1d22b4e6f8", "9c41d07be2a6510f"],
            "{extension}"
        );
        let scoring = compiled.scoring.as_ref().unwrap();
        for id in [
            ScoringInputId::ShapeListed,
            ScoringInputId::ShapeChanged,
            ScoringInputId::FalseBrowser,
        ] {
            assert!(
                scoring.inputs.iter().any(|input| input.id == id),
                "{extension}"
            );
        }
        let (_, warnings) =
            arkgate_policy::compile::compile_with_warnings(&policy, &examples).unwrap();
        assert!(warnings.is_empty(), "{warnings:#?}");
    }
}

/// The example of the given objects, in each of its three forms:
/// two kinds, three routes that give or ask, and the two inputs of the
/// score.
#[test]
fn the_given_example_knows_what_its_routes_give_and_ask() {
    use arkgate_engine::given::{Holder, Step};
    use arkgate_engine::scoring::ScoringInputId;
    let examples = repository().join("examples");
    for extension in EXTENSIONS {
        let path = examples.join(format!("behavior-given.{extension}"));
        let (policy, compiled) = load(&path).unwrap();
        let given = compiled.given.as_ref().unwrap();
        assert_eq!(given.keep_ticks, 24 * 3600 * 10, "{extension}");
        assert_eq!(given.slots, 16 * 65_536, "{extension}");
        assert_eq!(given.max_bytes, 262_144, "{extension}");
        assert_eq!(
            given.holder,
            Some(Holder::Cookie("session".into())),
            "{extension}"
        );
        // A kind is the place of its name in the sorted names.
        assert_eq!(given.kinds, ["invoice", "order"], "{extension}");
        let name = |route: u16| &*compiled.routes[usize::from(route)].id;
        let routes: Vec<_> = given
            .routes
            .iter()
            .map(|one| (name(one.route), one.asks, one.gives.len()))
            .collect();
        let expected = [
            ("orders", None, 2),
            ("order", Some(1), 1),
            ("invoice", Some(0), 0),
        ];
        assert_eq!(routes, expected, "{extension}");
        let orders = &given.routes[0].gives;
        assert_eq!(orders[0].kind, 1, "{extension}");
        let steps = [Step::Key("items".into()), Step::Any, Step::Key("id".into())];
        assert_eq!(orders[0].path, steps, "{extension}");
        let scoring = compiled.scoring.as_ref().unwrap();
        for id in [ScoringInputId::ObjectForeign, ScoringInputId::ObjectUngiven] {
            assert!(
                scoring.inputs.iter().any(|input| input.id == id),
                "{extension}"
            );
        }
        let (_, warnings) =
            arkgate_policy::compile::compile_with_warnings(&policy, &examples).unwrap();
        assert!(warnings.is_empty(), "{warnings:#?}");
    }
}

#[test]
fn the_agents_example_knows_its_agents_by_their_keys() {
    use arkgate_engine::agents::thumbprint;
    use arkgate_engine::scoring::ScoringInputId;
    let examples = repository().join("examples");
    for extension in EXTENSIONS {
        let path = examples.join(format!("agents.{extension}"));
        let (policy, compiled) = load(&path).unwrap();
        let block = compiled.agents.as_ref().unwrap();
        assert!(block.https, "{extension}");
        assert_eq!((block.skew_secs, block.max_age_secs), (60, 3_600));
        assert_eq!(block.forward.as_deref(), Some("x-verified-agent"));
        assert_eq!(block.impostor, Some(403), "{extension}");
        let [crawler, reader] = block.agents.as_slice() else {
            panic!("{extension}");
        };
        assert_eq!(
            (crawler.name.as_str(), crawler.keys.len()),
            ("search-crawler", 2)
        );
        assert_eq!(crawler.claims, ["examplesearchbot/"]);
        assert!(!crawler.scored && crawler.refuse.is_none());
        assert_eq!(
            (reader.name.as_str(), reader.keys.len()),
            ("bulk-reader", 1)
        );
        assert_eq!(reader.refuse, Some(403));
        // A signature names a key by its thumbprint, and the block finds
        // the agent by that name and by nothing else.
        for agent in &block.agents {
            for key in &agent.keys {
                assert_eq!(key.id, thumbprint(&key.x), "{extension}");
                let (found, _) = block.key(&key.id).unwrap();
                assert_eq!(found.name, agent.name);
            }
        }
        assert!(block.key("search-crawler").is_none());
        assert!(block.claims());
        let said = "mozilla/5.0 (compatible; examplesearchbot/2.1)";
        assert_eq!(block.claimed(said).unwrap().name, "search-crawler");
        assert!(block.claimed("mozilla/5.0 (x11; linux x86_64)").is_none());
        // Two lies reach the stage.
        let scoring = compiled.scoring.as_ref().unwrap();
        let lie = scoring
            .inputs
            .iter()
            .find(|input| input.id == ScoringInputId::FalseAgent);
        assert_eq!(lie.unwrap().weight, 60, "{extension}");
        assert!(scoring.stages[0].enter <= 120);
        let (_, warnings) =
            arkgate_policy::compile::compile_with_warnings(&policy, &examples).unwrap();
        assert!(warnings.is_empty(), "{warnings:#?}");
    }
}

/// Writes the JSON and TOML forms of an example from its KDL form.
#[test]
#[ignore = "writes files, run by hand after changing the KDL form of an example"]
fn rewrite_the_other_forms_of_the_behavior_example() {
    let examples = repository().join("examples");
    for name in [
        "behavior-kinds",
        "behavior-order",
        "behavior-fleet",
        "behavior-exploration",
        "scoring-campaign",
        "scoring-ladder",
        "scoring-rhythm",
        "scoring-challenge",
        "agents",
        "behavior-given",
        "behavior-shapes",
        "behavior-prompts",
    ] {
        let text = std::fs::read_to_string(examples.join(format!("{name}.kdl"))).unwrap();
        let policy = formats::parse(Format::Kdl, &text).unwrap();
        for (format, extension) in [(Format::Json, "json"), (Format::Toml, "toml")] {
            let written = formats::serialize(format, &policy).unwrap();
            std::fs::write(examples.join(format!("{name}.{extension}")), written).unwrap();
        }
    }
}
