//! Shapes: the `shapes` node of the `behavior` block. Defaults,
//! every bound at its limit and one beyond, what a shape is, the header
//! of an ingress, what the inputs of the score need, and the hash.

use arkgate_config::{Format, formats};
use arkgate_engine::given::Holder;
use arkgate_engine::scoring::ScoringInputId;
use arkgate_engine::shapes::Shapes as Limits;
use arkgate_policy::compile::compile_with_warnings;

use super::*;

const KDL: &str = r#"schema-version 1
trust {
    ingress "edge" {
        peer-cidrs "10.0.0.0/8"
        client-ip header="X-Real-IP"
    }
}
behavior {
    shapes header="x-client-shape" {
        holder cookie="session"
        listed "3f9a0c1d22b4e6f8" "00000000000000ff"
    }
    signal "sequential-id" weight=60
}
scoring {
    input "sequential-id" weight=60
    input "shape-listed" weight=40
    input "shape-changed" weight=40
    input "false-browser" weight=20
    stage enter=60 leave=20 {
        action "detect" reason="SCORE_WATCH"
    }
}
route "order" {
    match host="api.example.com" method="GET" path-prefix="/v1/orders/"
    upstream "app"
    on-engine-error "fail-closed"
    behavior role="object" {
        id segment=3
    }
}
"#;

fn base() -> Policy {
    formats::parse(Format::Kdl, KDL).unwrap()
}

fn with(change: impl FnOnce(&mut Policy)) -> Policy {
    let mut policy = base();
    change(&mut policy);
    policy
}

fn node(policy: &mut Policy) -> &mut BehaviorShapes {
    let block = policy.behavior.as_mut().unwrap();
    block.shapes.as_mut().unwrap()
}

fn accepts(change: impl FnOnce(&mut Policy)) -> arkgate_engine::shapes::Shapes {
    let policy = with(change);
    let found = problems(&policy);
    assert!(found.is_empty(), "{found:#?}");
    let compiled = compile(&policy, &fixtures()).unwrap();
    compiled.shapes.unwrap()
}

fn refuses(change: impl FnOnce(&mut Policy), location: &str, fragment: &str) {
    assert_problem(&with(change), location, fragment);
}

fn warnings(policy: &Policy) -> Vec<String> {
    let (_, warnings) = compile_with_warnings(policy, &fixtures()).unwrap();
    let text = |d: &arkgate_policy::Diagnostic| format!("{}: {}", d.location, d.message);
    warnings.iter().map(text).collect()
}

/// Drops one input of the score.
fn without(policy: &mut Policy, id: &str) {
    let block = policy.scoring.as_mut().unwrap();
    let before = block.inputs.len();
    let named = |input: &arkgate_config::scoring::ScoringInput| {
        serde_json::to_value(input.id).unwrap() == serde_json::Value::String(id.into())
    };
    block.inputs.retain(|input| !named(input));
    assert_eq!(block.inputs.len() + 1, before, "{id}");
}

#[test]
fn a_node_has_its_defaults_and_its_shapes_in_order() {
    let (compiled, found) = compile_with_warnings(&base(), &fixtures()).unwrap();
    assert!(found.is_empty(), "{found:#?}");
    let shapes = compiled.shapes.as_ref().unwrap();
    assert_eq!(shapes.keep_ticks, Limits::DEFAULT_KEEP_TICKS);
    assert_eq!(shapes.keep_ticks, 36_000);
    assert_eq!((shapes.many, shapes.share), (50, 5));
    assert_eq!(shapes.header.as_deref(), Some("x-client-shape"));
    assert_eq!(shapes.holder, Some(Holder::Cookie("session".into())));
    // Sorted, so that a request finds one by halving.
    assert_eq!(shapes.listed, ["00000000000000ff", "3f9a0c1d22b4e6f8"]);
    let scoring = compiled.scoring.as_ref().unwrap();
    for id in [
        ScoringInputId::ShapeListed,
        ScoringInputId::ShapeChanged,
        ScoringInputId::FalseBrowser,
    ] {
        assert!(scoring.inputs.iter().any(|input| input.id == id), "{id:?}");
    }

    // The node alone: nothing is listed, no session is followed, and no
    // header is read.
    let bare = accepts(|p| {
        *node(p) = BehaviorShapes::default();
        p.scoring = None;
    });
    assert_eq!(bare.header, None);
    assert_eq!(bare.holder, None);
    assert!(bare.listed.is_empty());
}

#[test]
fn a_policy_without_the_node_compiles_as_before() {
    let policy = with(|p| {
        p.behavior.as_mut().unwrap().shapes = None;
        p.scoring = None;
    });
    let (compiled, found) = compile_with_warnings(&policy, &fixtures()).unwrap();
    assert!(found.is_empty(), "{found:#?}");
    assert_eq!(compiled.shapes, None);
    let json = serde_json::to_string(&compiled).unwrap();
    assert!(!json.contains("shapes"), "{json}");
}

#[test]
fn the_time_and_the_two_numbers_have_bounds() {
    for (keep, ticks) in [("10m", 6_000), ("24h", 864_000), ("90m", 54_000)] {
        let shapes = accepts(|p| node(p).keep = Some(keep.into()));
        assert_eq!(shapes.keep_ticks, ticks, "{keep}");
    }
    assert_eq!(Limits::MIN_KEEP_TICKS, 6_000);
    assert_eq!(Limits::MAX_KEEP_TICKS, 864_000);
    for keep in ["9m", "25h", "600050ms"] {
        let set = |p: &mut Policy| node(p).keep = Some(keep.into());
        refuses(set, "behavior.shapes.keep", "from 10m to 24h");
    }
    refuses(
        |p| node(p).keep = Some("soon".into()),
        "behavior.shapes.keep",
        "",
    );

    for many in [10, 150] {
        let shapes = accepts(|p| node(p).many = Some(many));
        assert_eq!(u32::from(shapes.many), many);
    }
    for many in [0, 9, 151, u32::MAX] {
        let set = |p: &mut Policy| node(p).many = Some(many);
        refuses(set, "behavior.shapes.many", "outside 10 to 150");
    }

    for share in [1, 50] {
        let shapes = accepts(|p| node(p).share = Some(share));
        assert_eq!(u32::from(shapes.share), share);
    }
    for share in [0, 51, u32::MAX] {
        let set = |p: &mut Policy| node(p).share = Some(share);
        refuses(set, "behavior.shapes.share", "outside 1 to 50");
    }
}

#[test]
fn a_shape_is_sixteen_hex_digits_in_small_letters() {
    let bad = [
        "",
        "3f9a0c1d22b4e6f",
        "3f9a0c1d22b4e6f80",
        "3F9A0C1D22B4E6F8",
        "3f9a0c1d22b4e6fg",
        "0000000000000000",
        "t13d1516h2_8daaf",
    ];
    for text in bad {
        let set = |p: &mut Policy| node(p).listed = vec![text.into()];
        refuses(set, "behavior.shapes.listed[0]", "is no shape");
    }
    let twice = |p: &mut Policy| {
        let listed = &mut node(p).listed;
        let first = listed[0].clone();
        listed.push(first);
    };
    refuses(twice, "behavior.shapes.listed[2]", "listed twice");

    let shape = |number: usize| format!("{:016x}", number + 1);
    let most = accepts(|p| node(p).listed = (0..Limits::MAX_LISTED).map(shape).collect());
    assert_eq!(most.listed.len(), 64);
    let more = |p: &mut Policy| node(p).listed = (0..=Limits::MAX_LISTED).map(shape).collect();
    refuses(more, "behavior.shapes.listed", "at most 64 shapes");
}

#[test]
fn the_header_of_an_ingress_is_one_of_its_own() {
    // The name is kept in small letters, as every header of a policy.
    let shapes = accepts(|p| node(p).header = Some("X-Edge-Shape".into()));
    assert_eq!(shapes.header.as_deref(), Some("x-edge-shape"));
    // It is taken off every request that came through no ingress, so it
    // is none that a request needs.
    for name in [
        "cookie",
        "Host",
        "user-agent",
        "Authorization",
        "X-Forwarded-For",
    ] {
        let set = |p: &mut Policy| node(p).header = Some(name.into());
        refuses(set, "behavior.shapes.header", "a request needs");
    }
    let spaced = |p: &mut Policy| node(p).header = Some("x shape".into());
    refuses(spaced, "behavior.shapes.header", "invalid header name");
    let long = |p: &mut Policy| node(p).header = Some("x".repeat(65));
    refuses(long, "behavior.shapes.header", "at most 64 characters");
    assert_eq!(Limits::MAX_HEADER, 64);

    // Without an ingress nothing ever carries it.
    let alone = with(|p| p.trust.clear());
    let found = warnings(&alone);
    assert_eq!(found.len(), 1, "{found:#?}");
    assert!(
        found[0].starts_with("behavior.shapes.header: "),
        "{found:#?}"
    );
    assert!(found[0].contains("no `trust` block"), "{found:#?}");
}

#[test]
fn a_holder_is_a_cookie_or_a_header() {
    let holder = |cookie: Option<&str>, header: Option<&str>| BehaviorHolder {
        cookie: cookie.map(str::to_owned),
        header: header.map(str::to_owned),
    };
    let shapes = accepts(|p| node(p).holder = Some(holder(None, Some("X-Session"))));
    assert_eq!(shapes.holder, Some(Holder::Header("x-session".into())));
    let both = |p: &mut Policy| node(p).holder = Some(holder(Some("a"), Some("b")));
    refuses(both, "behavior.shapes.holder", "and not both");
    let neither = |p: &mut Policy| node(p).holder = Some(holder(None, None));
    refuses(neither, "behavior.shapes.holder", "and not both");
    let spaced = |p: &mut Policy| node(p).holder = Some(holder(Some("my session"), None));
    refuses(spaced, "behavior.shapes.holder", "the name of a cookie");
    let whole = |p: &mut Policy| node(p).holder = Some(holder(None, Some("Cookie")));
    refuses(whole, "behavior.shapes.holder", "name the cookie");
}

#[test]
fn an_input_says_when_it_can_never_fire() {
    // No node: each of the three says so.
    let none = with(|p| p.behavior.as_mut().unwrap().shapes = None);
    let found = warnings(&none);
    assert_eq!(found.len(), 3, "{found:#?}");
    for (line, id) in found
        .iter()
        .zip(["shape-listed", "shape-changed", "false-browser"])
    {
        assert!(line.contains(id), "{line}");
        assert!(line.contains("no `shapes` node"), "{line}");
    }

    // Nothing listed, and no session followed.
    let empty = with(|p| node(p).listed.clear());
    let found = warnings(&empty);
    assert_eq!(found.len(), 1, "{found:#?}");
    assert!(found[0].contains("shape-listed"), "{found:#?}");
    assert!(found[0].contains("lists no shape"), "{found:#?}");
    let loose = with(|p| node(p).holder = None);
    let found = warnings(&loose);
    assert_eq!(found.len(), 1, "{found:#?}");
    assert!(found[0].contains("shape-changed"), "{found:#?}");
    assert!(found[0].contains("no `holder`"), "{found:#?}");
}

#[test]
fn the_false_browser_adds_to_another_input() {
    // The three other inputs of the base policy count, so it has what it
    // adds to. With none of them the block is refused.
    let alone = |p: &mut Policy| {
        for id in ["sequential-id", "shape-listed", "shape-changed"] {
            without(p, id);
        }
    };
    refuses(
        alone,
        "scoring.inputs[false-browser]",
        "adds to a request that has another input",
    );
    // One that counts is enough.
    let one = with(|p| {
        for id in ["sequential-id", "shape-changed"] {
            without(p, id);
        }
    });
    let found = problems(&one);
    assert!(found.is_empty(), "{found:#?}");
}

#[test]
fn the_hash_follows_every_part_of_it() {
    let hash = |policy: &Policy| policy_hash(&compile(policy, &fixtures()).unwrap()).unwrap();
    let usual = hash(&base());
    assert_eq!(usual, hash(&base()));
    // What the node has by itself can be written, and the order of the
    // list is not a part of the policy.
    let written = with(|p| {
        let node = node(p);
        node.keep = Some("1h".into());
        node.many = Some(50);
        node.share = Some(5);
        node.listed.reverse();
    });
    assert_eq!(usual, hash(&written));
    let changes: [fn(&mut Policy); 7] = [
        |p| node(p).keep = Some("2h".into()),
        |p| node(p).many = Some(51),
        |p| node(p).share = Some(6),
        |p| node(p).header = Some("x-edge-shape".into()),
        |p| node(p).holder = None,
        |p| node(p).listed.truncate(1),
        |p| node(p).listed[0] = "3f9a0c1d22b4e6f9".into(),
    ];
    let mut seen = vec![usual];
    for change in changes {
        let other = hash(&with(change));
        assert!(!seen.contains(&other), "a change kept or repeated a hash");
        seen.push(other);
    }
}

#[test]
fn the_three_forms_say_the_same() {
    let policy = base();
    let compiled = compile(&policy, &fixtures()).unwrap();
    for format in [Format::Kdl, Format::Json, Format::Toml] {
        let text = formats::serialize(format, &policy).unwrap();
        let read = formats::parse(format, &text).unwrap();
        assert_eq!(read, policy, "{format:?}");
        assert_eq!(compile(&read, &fixtures()).unwrap(), compiled, "{format:?}");
    }
}
