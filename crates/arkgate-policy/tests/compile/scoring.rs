//! The `campaign` node of the `scoring` block: defaults, every
//! bound at its limit and one beyond, the three formats and the hash.

use arkgate_config::{Format, formats};
use arkgate_engine::scoring::{ScoringCampaign, ScoringInputId};

use super::*;

const CAMPAIGN: &str = r#"schema-version 1
scoring {
    mode "enforce"
    campaign window="5m" clients=4 min-samples=12 share=60
    input "rule-block" weight=30
    input "rate-limited" weight=10
    input "campaign" weight=100
    stage enter=100 leave=20 {
        action "block" reason="SCORE_HOLD" status=429 hold="10m"
    }
}
"#;

fn read(text: &str) -> Policy {
    formats::parse(Format::Kdl, text).unwrap()
}

/// The policy with another `campaign` line.
fn with(line: &str) -> Policy {
    let usual = "    campaign window=\"5m\" clients=4 min-samples=12 share=60\n";
    assert!(CAMPAIGN.contains(usual));
    read(&CAMPAIGN.replace(usual, line))
}

fn campaign(policy: &Policy) -> Option<ScoringCampaign> {
    let compiled = compile(policy, &fixtures()).unwrap();
    compiled.scoring.unwrap().campaign
}

#[test]
fn the_node_compiles_with_what_it_says_and_with_its_defaults() {
    let said = campaign(&read(CAMPAIGN)).unwrap();
    assert_eq!(
        (
            said.window_ticks,
            said.clients,
            said.min_samples,
            said.share
        ),
        (3_000, 4, 12, 60)
    );
    let usual = campaign(&with("    campaign\n")).unwrap();
    assert_eq!(
        (
            usual.window_ticks,
            usual.clients,
            usual.min_samples,
            usual.share
        ),
        (6_000, 5, 20, 50)
    );
    // The input is the 28th of 40 and keeps that place, because a record
    // names an input by it. It is no signal of the behavior block.
    let compiled = compile(&read(CAMPAIGN), &fixtures()).unwrap();
    let inputs = compiled.scoring.unwrap().inputs;
    assert_eq!(inputs.last().unwrap().id, ScoringInputId::Campaign);
    assert_eq!(ScoringInputId::ALL.len(), 40);
    assert_eq!(ScoringInputId::ALL[27], ScoringInputId::Campaign);
    assert!(!ScoringInputId::Campaign.behavior_signal());
    assert_eq!(
        ScoringInputId::named("campaign"),
        Some(ScoringInputId::Campaign)
    );
    // The bounds themselves.
    for (line, found) in [
        (
            "    campaign window=\"10s\" clients=2 min-samples=2 share=1\n",
            (100, 2, 2, 1),
        ),
        (
            "    campaign window=\"24h\" clients=100 min-samples=1000000 share=100\n",
            (864_000, 100, 1_000_000, 100),
        ),
    ] {
        let c = campaign(&with(line)).unwrap();
        assert_eq!((c.window_ticks, c.clients, c.min_samples, c.share), found);
    }
}

#[test]
fn a_policy_without_the_node_is_what_it_was() {
    let mut policy = read(CAMPAIGN);
    let block = policy.scoring.as_mut().unwrap();
    block.campaign = None;
    block.inputs.pop();
    let compiled = compile(&policy, &fixtures()).unwrap();
    assert_eq!(compiled.scoring.as_ref().unwrap().campaign, None);
    let json = serde_json::to_string(&compiled).unwrap();
    assert!(!json.contains("campaign"), "{json}");
    // And the node is part of the hash.
    let with_node = compile(&read(CAMPAIGN), &fixtures()).unwrap();
    assert_ne!(
        policy_hash(&compiled).unwrap(),
        policy_hash(&with_node).unwrap()
    );
    let other = compile(
        &with("    campaign window=\"5m\" clients=4 min-samples=12 share=61\n"),
        &fixtures(),
    );
    assert_ne!(
        policy_hash(&other.unwrap()).unwrap(),
        policy_hash(&with_node).unwrap()
    );
}

#[test]
fn the_node_and_its_input_need_each_other() {
    let mut alone = read(CAMPAIGN);
    alone.scoring.as_mut().unwrap().inputs.pop();
    assert_problem(&alone, "scoring.campaign", "needs `input \"campaign\"`");
    let mut unnamed = read(CAMPAIGN);
    unnamed.scoring.as_mut().unwrap().campaign = None;
    assert_problem(
        &unnamed,
        "scoring.inputs[campaign]",
        "needs the `campaign` node",
    );
    // A limit does not count for a campaign, so a block with that input
    // alone has nothing that a campaign is seen by.
    let mut limits = read(CAMPAIGN);
    limits.scoring.as_mut().unwrap().inputs.remove(0);
    assert_problem(&limits, "scoring.campaign", "names none that counts");
}

#[test]
fn every_value_has_its_bounds() {
    for (line, at, said) in [
        ("window=\"9s\"", "window", "outside 10s to 24h"),
        ("window=\"25h\"", "window", "outside 10s to 24h"),
        ("window=\"1050ms\"", "window", "not a multiple of 100ms"),
        ("clients=1", "clients", "1 is outside 2 to 100"),
        (
            "clients=101 min-samples=200",
            "clients",
            "101 is outside 2 to 100",
        ),
        ("min-samples=0", "min-samples", "0 is outside 1 to 1000000"),
        ("min-samples=1000001", "min-samples", "outside 1 to 1000000"),
        ("share=0", "share", "0 is outside 1 to 100"),
        ("share=101", "share", "101 is outside 1 to 100"),
        // Fewer requests than addresses could never be.
        (
            "clients=10 min-samples=9",
            "min-samples",
            "at least `clients`",
        ),
        ("min-samples=4", "min-samples", "at least `clients`"),
    ] {
        let policy = with(&format!("    campaign {line}\n"));
        assert_problem(&policy, &format!("scoring.campaign.{at}"), said);
    }
    assert!(problems(&with("    campaign clients=10 min-samples=10\n")).is_empty());
}

#[test]
fn the_text_of_the_node_is_strict() {
    let parse = |line: &str| {
        let usual = "    campaign window=\"5m\" clients=4 min-samples=12 share=60\n";
        formats::parse(Format::Kdl, &CAMPAIGN.replace(usual, line)).map(|_| ())
    };
    assert!(parse("    campaign\n").is_ok());
    for line in [
        "    campaign \"all\"\n",
        "    campaign clients=\"4\"\n",
        "    campaign window=300\n",
        "    campaign addresses=4\n",
        "    campaign share=50.5\n",
        "    campaign clients=-1\n",
        "    campaign {\n        clients 4\n    }\n",
        "    campaign\n    campaign\n",
    ] {
        assert!(parse(line).is_err(), "{line}");
    }
}

#[test]
fn the_three_formats_hold_the_same_node() {
    let policy = read(CAMPAIGN);
    let hash = policy_hash(&compile(&policy, &fixtures()).unwrap()).unwrap();
    for format in [Format::Kdl, Format::Json, Format::Toml] {
        let text = formats::serialize(format, &policy).unwrap();
        let back = formats::parse(format, &text).unwrap();
        assert_eq!(back, policy, "{text}");
        let again = policy_hash(&compile(&back, &fixtures()).unwrap()).unwrap();
        assert_eq!(again, hash);
    }
    // A bare node is written as a bare node and reads back as one.
    let bare = with("    campaign\n");
    for format in [Format::Kdl, Format::Json, Format::Toml] {
        let text = formats::serialize(format, &bare).unwrap();
        assert_eq!(formats::parse(format, &text).unwrap(), bare, "{text}");
    }
}
