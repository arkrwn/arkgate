//! Prompts: the `prompts` node of the `behavior` block and the
//! `prompt` and `answer` nodes of the routes. Defaults, every bound at its
//! limit and one beyond, what a mark is, which routes take a prompt, what
//! the inputs of the score need, and the hash.

use arkgate_config::{Format, formats};
use arkgate_engine::given::{Holder, Step};
use arkgate_engine::prompts::Prompts as Limits;
use arkgate_engine::scoring::ScoringInputId;
use arkgate_policy::compile::compile_with_warnings;

use super::*;

const KDL: &str = r#"schema-version 1
behavior {
    prompts asked=200000 answered=2000000 over="refuse" leak="cut" {
        holder cookie="session"
        marks "kept-apart-7f3a9c41d2e8" "Another-Mark-0001-of-it"
    }
    signal "sequential-id" weight=60
}
scoring {
    input "sequential-id" weight=60
    input "prompt-injected" weight=40
    input "prompt-varied" weight=30
    input "prompt-over" weight=20
    input "prompt-leaked" weight=60
    stage enter=60 leave=20 {
        action "detect" reason="SCORE_WATCH"
    }
}
route "chat" {
    match host="api.example.com" method="POST" path="/v1/chat"
    upstream "app"
    on-engine-error "fail-closed"
    body content-type="application/json" {
        max-bytes 65536
        max-inspect-time "5ms"
        on-oversize "block" status=413
        on-unparseable "block" status=400
    }
    behavior {
        prompt json="/messages/*/content"
        prompt json="/messages/*/content/*/text"
        answer json="/choices/*/delta/content"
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

fn node(policy: &mut Policy) -> &mut BehaviorPrompts {
    let block = policy.behavior.as_mut().unwrap();
    block.prompts.as_mut().unwrap()
}

/// The `behavior` node of the route that takes a prompt.
fn chat(policy: &mut Policy) -> &mut RouteBehavior {
    policy.routes[0].behavior.as_mut().unwrap()
}

fn place(json: &str) -> BehaviorText {
    BehaviorText { json: json.into() }
}

fn accepts(change: impl FnOnce(&mut Policy)) -> arkgate_engine::prompts::Prompts {
    let policy = with(change);
    let found = problems(&policy);
    assert!(found.is_empty(), "{found:#?}");
    let compiled = compile(&policy, &fixtures()).unwrap();
    compiled.prompts.unwrap()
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
fn a_node_has_its_defaults_and_the_routes_that_take_a_prompt() {
    let (compiled, found) = compile_with_warnings(&base(), &fixtures()).unwrap();
    assert!(found.is_empty(), "{found:#?}");
    let prompts = compiled.prompts.as_ref().unwrap();
    assert_eq!(prompts.keep_ticks, Limits::DEFAULT_KEEP_TICKS);
    assert_eq!(prompts.keep_ticks, 18_000);
    assert_eq!(prompts.window_ticks, 600);
    assert_eq!(prompts.tries, 8);
    assert_eq!((prompts.asked, prompts.answered), (200_000, 2_000_000));
    assert!(prompts.refuse && prompts.cut);
    assert_eq!(prompts.holder, Some(Holder::Cookie("session".into())));
    // Sorted and as they were written: an answer is searched whatever
    // its capitals.
    assert_eq!(
        prompts.marks,
        ["Another-Mark-0001-of-it", "kept-apart-7f3a9c41d2e8"]
    );
    // The route by its place in the policy, with its pointers as steps.
    assert_eq!(prompts.routes.len(), 1);
    let taken = prompts.route(0).unwrap();
    assert_eq!((taken.prompt.len(), taken.answer.len()), (2, 1));
    let name = |text: &str| Step::Key(text.into());
    assert_eq!(
        taken.prompt[0],
        [name("messages"), Step::Any, name("content")]
    );
    assert_eq!(
        taken.answer[0],
        [name("choices"), Step::Any, name("delta"), name("content")]
    );
    assert!(prompts.route(1).is_none());
    let scoring = compiled.scoring.as_ref().unwrap();
    for id in [
        ScoringInputId::PromptInjected,
        ScoringInputId::PromptVaried,
        ScoringInputId::PromptOver,
        ScoringInputId::PromptLeaked,
    ] {
        assert!(scoring.inputs.iter().any(|input| input.id == id), "{id:?}");
    }

    // The node alone: no budget, no mark, no session, and nothing is
    // refused or cut.
    let bare = accepts(|p| {
        *node(p) = BehaviorPrompts::default();
        chat(p).answer.clear();
        p.scoring = None;
    });
    assert_eq!((bare.asked, bare.answered), (0, 0));
    assert!(!bare.refuse && !bare.cut);
    assert_eq!(bare.holder, None);
    assert!(bare.marks.is_empty());
    assert_eq!(bare.routes.len(), 1);
}

#[test]
fn a_policy_without_the_node_compiles_as_before() {
    let policy = with(|p| {
        p.behavior.as_mut().unwrap().prompts = None;
        chat(p).prompt.clear();
        chat(p).answer.clear();
        p.scoring = None;
    });
    let (compiled, found) = compile_with_warnings(&policy, &fixtures()).unwrap();
    assert!(found.is_empty(), "{found:#?}");
    assert_eq!(compiled.prompts, None);
    let json = serde_json::to_string(&compiled).unwrap();
    assert!(!json.contains("prompts"), "{json}");
}

#[test]
fn the_times_and_the_numbers_have_bounds() {
    for (keep, ticks) in [("1m", 600), ("24h", 864_000), ("90m", 54_000)] {
        let prompts = accepts(|p| node(p).keep = Some(keep.into()));
        assert_eq!(prompts.keep_ticks, ticks, "{keep}");
    }
    assert_eq!(Limits::MIN_KEEP_TICKS, 600);
    assert_eq!(Limits::MAX_KEEP_TICKS, 864_000);
    for keep in ["59s", "25h", "60050ms"] {
        let set = |p: &mut Policy| node(p).keep = Some(keep.into());
        refuses(set, "behavior.prompts.keep", "from 1m to 24h");
    }
    let soon = |p: &mut Policy| node(p).keep = Some("soon".into());
    refuses(soon, "behavior.prompts.keep", "");

    // A window is as long as a client is remembered at the most.
    for (window, ticks) in [("10s", 100), ("30m", 18_000), ("90s", 900)] {
        let prompts = accepts(|p| node(p).window = Some(window.into()));
        assert_eq!(prompts.window_ticks, ticks, "{window}");
    }
    let day = accepts(|p| {
        node(p).keep = Some("24h".into());
        node(p).window = Some("24h".into());
    });
    assert_eq!(day.window_ticks, Limits::MAX_WINDOW_TICKS);
    for window in ["9s", "25h", "10050ms"] {
        let set = |p: &mut Policy| node(p).window = Some(window.into());
        refuses(set, "behavior.prompts.window", "from 10s to 24h");
    }
    let longer = |p: &mut Policy| node(p).window = Some("31m".into());
    refuses(longer, "behavior.prompts.window", "at most `keep`");

    for tries in [3, 1000] {
        let prompts = accepts(|p| node(p).tries = Some(tries));
        assert_eq!(u32::from(prompts.tries), tries);
    }
    for tries in [0, 2, 1001, u32::MAX] {
        let set = |p: &mut Policy| node(p).tries = Some(tries);
        refuses(set, "behavior.prompts.tries", "outside 3 to 1000");
    }

    for bytes in [1024, 1 << 30] {
        let prompts = accepts(|p| {
            node(p).asked = Some(bytes);
            node(p).answered = Some(bytes);
        });
        assert_eq!((prompts.asked, prompts.answered), (bytes, bytes));
    }
    for bytes in [0, 1023, (1 << 30) + 1, u32::MAX] {
        let asked = |p: &mut Policy| node(p).asked = Some(bytes);
        refuses(asked, "behavior.prompts.asked", "a budget is in bytes");
        let answered = |p: &mut Policy| node(p).answered = Some(bytes);
        refuses(
            answered,
            "behavior.prompts.answered",
            "a budget is in bytes",
        );
    }
}

#[test]
fn a_choice_needs_what_it_acts_on() {
    // One budget is enough for `over`, and `detect` is a choice too.
    let one = accepts(|p| node(p).asked = None);
    assert!(one.refuse);
    assert_eq!((one.asked, one.answered), (0, 2_000_000));
    let detect = accepts(|p| node(p).over = Some(PromptsOver::Detect));
    assert!(!detect.refuse);
    for over in [PromptsOver::Detect, PromptsOver::Refuse] {
        let none = |p: &mut Policy| {
            node(p).asked = None;
            node(p).answered = None;
            node(p).over = Some(over);
        };
        refuses(
            none,
            "behavior.prompts.over",
            "neither `asked` nor `answered`",
        );
    }
    let detect = accepts(|p| node(p).leak = Some(PromptsLeak::Detect));
    assert!(!detect.cut);
    for leak in [PromptsLeak::Detect, PromptsLeak::Cut] {
        let none = |p: &mut Policy| {
            node(p).marks.clear();
            node(p).leak = Some(leak);
        };
        refuses(none, "behavior.prompts.leak", "has no `marks`");
    }
}

#[test]
fn a_mark_is_a_text_that_nothing_else_is() {
    let bad = [
        "",
        "short-mark-0001",
        "aaaaaaaaaaaaaaaaaaaaaaaa",
        "kept apart 7f3a9c41d2e8",
        "kept-apart-7f3a9c41d2e8!",
        "kept-apart-\u{e9}-7f3a9c41d2e8",
    ];
    for text in bad {
        let set = |p: &mut Policy| node(p).marks = vec![text.into()];
        refuses(set, "behavior.prompts.marks[0]", "a mark is 16 to 128");
    }
    let long = |p: &mut Policy| node(p).marks = vec!["abcdef-0123456789".repeat(8)];
    refuses(long, "behavior.prompts.marks[0]", "a mark is 16 to 128");
    // A capital and a small letter are the same letter to the search.
    let twice = |p: &mut Policy| {
        let marks = &mut node(p).marks;
        let first = marks[0].to_ascii_uppercase();
        marks.push(first);
    };
    refuses(twice, "behavior.prompts.marks[2]", "there twice");

    let mark = |number: usize| format!("mark-of-the-policy-{number:04}");
    let most = accepts(|p| node(p).marks = (0..Limits::MAX_MARKS).map(mark).collect());
    assert_eq!(most.marks.len(), 16);
    let more = |p: &mut Policy| node(p).marks = (0..=Limits::MAX_MARKS).map(mark).collect();
    refuses(more, "behavior.prompts.marks", "at most 16 marks");
}

#[test]
fn a_holder_is_a_cookie_or_a_header() {
    let holder = |cookie: Option<&str>, header: Option<&str>| BehaviorHolder {
        cookie: cookie.map(str::to_owned),
        header: header.map(str::to_owned),
    };
    let prompts = accepts(|p| node(p).holder = Some(holder(None, Some("X-Session"))));
    assert_eq!(prompts.holder, Some(Holder::Header("x-session".into())));
    let both = |p: &mut Policy| node(p).holder = Some(holder(Some("a"), Some("b")));
    refuses(both, "behavior.prompts.holder", "and not both");
    let whole = |p: &mut Policy| node(p).holder = Some(holder(None, Some("Cookie")));
    refuses(whole, "behavior.prompts.holder", "name the cookie");
}

#[test]
fn a_route_says_where_its_prompt_stands() {
    // The places of a route, each once and four of a kind at the most.
    let most = accepts(|p| {
        chat(p).prompt = (0..Limits::MAX_PLACES)
            .map(|at| place(&format!("/p{at}")))
            .collect();
        chat(p).answer = (0..Limits::MAX_PLACES)
            .map(|at| place(&format!("/a{at}")))
            .collect();
    });
    let taken = most.route(0).unwrap();
    assert_eq!((taken.prompt.len(), taken.answer.len()), (4, 4));
    let more =
        |p: &mut Policy| chat(p).prompt = (0..5).map(|at| place(&format!("/p{at}"))).collect();
    refuses(
        more,
        "routes[chat].behavior.prompt",
        "at most 4 are allowed",
    );
    let more =
        |p: &mut Policy| chat(p).answer = (0..5).map(|at| place(&format!("/a{at}"))).collect();
    refuses(
        more,
        "routes[chat].behavior.answer",
        "at most 4 are allowed",
    );
    let twice = |p: &mut Policy| chat(p).prompt.push(place("/messages/*/content"));
    refuses(twice, "routes[chat].behavior.prompt[2]", "named twice");
    for bad in ["", "messages", "/", "/a//b", "/a~2", "/a/b/c/d/e/f/g/h/i"] {
        let set = |p: &mut Policy| chat(p).prompt = vec![place(bad)];
        refuses(set, "routes[chat].behavior.prompt[0]", "");
        let set = |p: &mut Policy| chat(p).answer = vec![place(bad)];
        refuses(set, "routes[chat].behavior.answer[0]", "");
    }
    // The same place may carry the prompt and the text of the answer.
    let same = accepts(|p| chat(p).answer = vec![place("/messages/*/content")]);
    assert_eq!(
        same.route(0).unwrap().answer,
        same.route(0).unwrap().prompt[..1]
    );

    // An answer is told from a prompt, a prompt is read from a body, and
    // something has to read it.
    let alone = |p: &mut Policy| chat(p).prompt.clear();
    refuses(alone, "routes[chat].behavior.answer", "add a `prompt` node");
    let bodiless = |p: &mut Policy| p.routes[0].body = None;
    refuses(
        bodiless,
        "routes[chat].behavior.prompt",
        "no `body` section",
    );
    let unread = |p: &mut Policy| {
        p.behavior.as_mut().unwrap().prompts = None;
        p.scoring = None;
    };
    refuses(unread, "routes[chat].behavior", "no `prompts` node");

    // A second route of the policy takes one as well, each by its place.
    let two = accepts(|p| {
        p.routes[1].body = p.routes[0].body.clone();
        p.routes[1].behavior.as_mut().unwrap().prompt = vec![place("/note")];
    });
    assert_eq!(two.routes.len(), 2);
    assert_eq!(two.route(1).unwrap().prompt.len(), 1);
    assert!(two.route(1).unwrap().answer.is_empty());
}

#[test]
fn the_node_says_when_it_reads_or_finds_nothing() {
    // No route with a prompt: the node reads nothing.
    let idle = with(|p| {
        chat(p).prompt.clear();
        chat(p).answer.clear();
    });
    let found = warnings(&idle);
    assert_eq!(found.len(), 1, "{found:#?}");
    assert!(found[0].starts_with("behavior.prompts: "), "{found:#?}");
    assert!(
        found[0].contains("no route has a `prompt` node"),
        "{found:#?}"
    );

    // A place for the text of an answer, and no mark to look for.
    let markless = with(|p| {
        node(p).marks.clear();
        node(p).leak = None;
        without(p, "prompt-leaked");
    });
    let found = warnings(&markless);
    assert_eq!(found.len(), 1, "{found:#?}");
    assert!(
        found[0].starts_with("routes[chat].behavior.answer: "),
        "{found:#?}"
    );
    assert!(found[0].contains("has no `marks`"), "{found:#?}");

    // Marks, and no place for the text of an answer in pieces.
    let whole = with(|p| chat(p).answer.clear());
    let found = warnings(&whole);
    assert_eq!(found.len(), 1, "{found:#?}");
    assert!(
        found[0].starts_with("routes[chat].behavior.answer: "),
        "{found:#?}"
    );
    assert!(found[0].contains("two pieces share"), "{found:#?}");
}

#[test]
fn an_input_says_when_it_can_never_fire() {
    // No node: each of the four says so.
    let none = with(|p| {
        p.behavior.as_mut().unwrap().prompts = None;
        chat(p).prompt.clear();
        chat(p).answer.clear();
    });
    let found = warnings(&none);
    assert_eq!(found.len(), 4, "{found:#?}");
    let ids = [
        "prompt-injected",
        "prompt-varied",
        "prompt-over",
        "prompt-leaked",
    ];
    for (line, id) in found.iter().zip(ids) {
        assert!(line.contains(id), "{line}");
        assert!(line.contains("no `prompts` node"), "{line}");
    }

    // No budget, and no mark.
    let free = with(|p| {
        node(p).asked = None;
        node(p).answered = None;
        node(p).over = None;
    });
    let found = warnings(&free);
    assert_eq!(found.len(), 1, "{found:#?}");
    assert!(found[0].contains("prompt-over"), "{found:#?}");
    assert!(found[0].contains("no budget"), "{found:#?}");
    let markless = with(|p| {
        node(p).marks.clear();
        node(p).leak = None;
        chat(p).answer.clear();
    });
    let found = warnings(&markless);
    assert_eq!(found.len(), 1, "{found:#?}");
    assert!(found[0].contains("prompt-leaked"), "{found:#?}");
    assert!(found[0].contains("no `marks`"), "{found:#?}");
}

#[test]
fn the_hash_follows_every_part_of_it() {
    let hash = |policy: &Policy| policy_hash(&compile(policy, &fixtures()).unwrap()).unwrap();
    let usual = hash(&base());
    assert_eq!(usual, hash(&base()));
    // What the node has by itself can be written, and the order of the
    // marks is not a part of the policy.
    let written = with(|p| {
        let node = node(p);
        node.keep = Some("30m".into());
        node.tries = Some(8);
        node.window = Some("1m".into());
        node.marks.reverse();
    });
    assert_eq!(usual, hash(&written));
    let changes: [fn(&mut Policy); 12] = [
        |p| node(p).keep = Some("1h".into()),
        |p| node(p).tries = Some(9),
        |p| node(p).window = Some("2m".into()),
        |p| node(p).asked = Some(200_001),
        |p| node(p).answered = Some(2_000_001),
        |p| node(p).over = Some(PromptsOver::Detect),
        |p| node(p).leak = Some(PromptsLeak::Detect),
        |p| node(p).holder = None,
        |p| node(p).marks.truncate(1),
        |p| node(p).marks[0] = "kept-apart-7f3a9c41d2e9".into(),
        |p| chat(p).prompt.truncate(1),
        |p| {
            chat(p).answer[0] = BehaviorText {
                json: "/delta/text".into(),
            }
        },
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
