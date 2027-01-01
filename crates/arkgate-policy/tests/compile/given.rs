//! Given objects: the `given` node of the `behavior` block, the
//! `gives` nodes of the routes and the `kind` of an `id`. Defaults, every
//! bound at its limit and one beyond, what the routes have to agree on,
//! and the hash.

use arkgate_config::{Format, formats};
use arkgate_engine::given::{Given as Limits, Holder, Step};
use arkgate_policy::compile::compile_with_warnings;

use super::*;

const KDL: &str = r#"schema-version 1
behavior {
    given
    signal "sequential-id" weight=60
}
scoring {
    input "sequential-id" weight=60
    input "object-foreign" weight=60
    input "object-ungiven" weight=15
    stage enter=60 leave=20 {
        action "detect" reason="SCORE_WATCH"
    }
}
route "orders" {
    match host="api.example.com" method="GET" path="/v1/orders"
    upstream "app"
    on-engine-error "fail-closed"
    behavior role="api" {
        gives "order" json="/items/*/id"
    }
}
route "order" {
    match host="api.example.com" method="GET" path-prefix="/v1/orders/"
    upstream "app"
    on-engine-error "fail-closed"
    behavior role="object" {
        id segment=3 kind="order"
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

fn node(policy: &mut Policy) -> &mut BehaviorGiven {
    let block = policy.behavior.as_mut().unwrap();
    block.given.as_mut().unwrap()
}

/// The `behavior` node of the route that lists, and of the one that asks.
fn lists(policy: &mut Policy) -> &mut RouteBehavior {
    policy.routes[0].behavior.as_mut().unwrap()
}

fn asks(policy: &mut Policy) -> &mut RouteBehavior {
    policy.routes[1].behavior.as_mut().unwrap()
}

fn gives(kind: &str, json: &str) -> BehaviorGives {
    BehaviorGives {
        kind: kind.into(),
        json: json.into(),
    }
}

fn accepts(change: impl FnOnce(&mut Policy)) -> arkgate_engine::given::Given {
    let policy = with(change);
    let found = problems(&policy);
    assert!(found.is_empty(), "{found:#?}");
    let compiled = compile(&policy, &fixtures()).unwrap();
    compiled.given.unwrap()
}

fn refuses(change: impl FnOnce(&mut Policy), location: &str, fragment: &str) {
    assert_problem(&with(change), location, fragment);
}

fn warnings(policy: &Policy) -> Vec<String> {
    let (_, warnings) = compile_with_warnings(policy, &fixtures()).unwrap();
    let text = |d: &arkgate_policy::Diagnostic| format!("{}: {}", d.location, d.message);
    warnings.iter().map(text).collect()
}

#[test]
fn a_node_alone_has_the_defaults_and_knows_its_routes() {
    let (compiled, found) = compile_with_warnings(&base(), &fixtures()).unwrap();
    assert!(found.is_empty(), "{found:#?}");
    let given = compiled.given.as_ref().unwrap();
    assert_eq!(given.keep_ticks, Limits::DEFAULT_KEEP_TICKS);
    assert_eq!(given.keep_ticks, 24 * 36_000);
    assert_eq!(given.slots, 16 * 65_536);
    assert_eq!(given.max_bytes, 262_144);
    assert_eq!(given.holder, None);
    assert_eq!(given.kinds, ["order"]);
    let [list, one] = given.routes.as_slice() else {
        panic!("{:#?}", given.routes);
    };
    assert_eq!((list.route, list.asks, list.gives.len()), (0, None, 1));
    assert_eq!(list.gives[0].kind, 0);
    let steps = [Step::Key("items".into()), Step::Any, Step::Key("id".into())];
    assert_eq!(list.gives[0].path, steps);
    assert_eq!((one.route, one.asks), (1, Some(0)));
    assert!(one.gives.is_empty());
    // The table finds a route by its place in the policy.
    assert_eq!(given.route(1), Some(one));
    assert_eq!(given.route(2), None);
    assert_eq!(given.kind(0), Some("order"));
    assert_eq!(given.kind(1), None);
}

#[test]
fn a_policy_without_the_node_compiles_as_before() {
    let policy = with(|p| {
        p.behavior.as_mut().unwrap().given = None;
        lists(p).gives.clear();
        asks(p).id.as_mut().unwrap().kind = None;
        p.scoring = None;
    });
    let (compiled, found) = compile_with_warnings(&policy, &fixtures()).unwrap();
    assert!(found.is_empty(), "{found:#?}");
    assert_eq!(compiled.given, None);
    let json = serde_json::to_string(&compiled).unwrap();
    assert!(!json.contains("given"), "{json}");
}

#[test]
fn the_time_the_memory_and_the_bytes_have_bounds() {
    for (keep, ticks) in [("1m", 600), ("168h", 6_048_000), ("90s", 900)] {
        let given = accepts(|p| node(p).keep = Some(keep.into()));
        assert_eq!(given.keep_ticks, ticks, "{keep}");
    }
    assert_eq!(Limits::MIN_KEEP_TICKS, 600);
    assert_eq!(Limits::MAX_KEEP_TICKS, 6_048_000);
    for keep in ["59s", "169h", "60050ms"] {
        let set = |p: &mut Policy| node(p).keep = Some(keep.into());
        refuses(set, "behavior.given.keep", "from 1m to 168h");
    }
    refuses(
        |p| node(p).keep = Some("soon".into()),
        "behavior.given.keep",
        "",
    );

    for (memory, slots) in [(1, 65_536), (1024, 67_108_864)] {
        let given = accepts(|p| node(p).memory = Some(memory));
        assert_eq!(given.slots, slots, "{memory}");
    }
    for memory in [0, 1025, u32::MAX] {
        let set = |p: &mut Policy| node(p).memory = Some(memory);
        refuses(set, "behavior.given.memory", "outside 1 to 1024");
    }

    for bytes in [1024, 4 * 1024 * 1024] {
        let given = accepts(|p| node(p).max_bytes = Some(bytes));
        assert_eq!(given.max_bytes, bytes);
    }
    for bytes in [0, 1023, 4 * 1024 * 1024 + 1] {
        let set = |p: &mut Policy| node(p).max_bytes = Some(bytes);
        refuses(set, "behavior.given.max-bytes", "outside 1024 to 4194304");
    }
}

#[test]
fn a_holder_is_a_cookie_or_a_header() {
    let cookie = |name: &str| BehaviorHolder {
        cookie: Some(name.into()),
        header: None,
    };
    let header = |name: &str| BehaviorHolder {
        cookie: None,
        header: Some(name.into()),
    };
    let at = "behavior.given.holder";
    for name in ["session", "__Host-sid", "a", "s.1_2-3", &"c".repeat(64)] {
        let given = accepts(|p| node(p).holder = Some(cookie(name)));
        assert_eq!(given.holder, Some(Holder::Cookie(name.into())), "{name}");
    }
    for name in ["", "a b", "a=b", "a;b", "caf\u{e9}", &"c".repeat(65)] {
        let set = |p: &mut Policy| node(p).holder = Some(cookie(name));
        refuses(set, at, "the name of a cookie");
    }
    // The name of a header is kept in small letters.
    let given = accepts(|p| node(p).holder = Some(header("X-Session")));
    assert_eq!(given.holder, Some(Holder::Header("x-session".into())));
    let long = "h".repeat(65);
    refuses(|p| node(p).holder = Some(header(&long)), at, "at most 64");
    let whole = |p: &mut Policy| node(p).holder = Some(header("Cookie"));
    refuses(whole, at, "name the cookie with `cookie`");
    refuses(|p| node(p).holder = Some(header("a b")), at, "");
    // One of the two, and exactly one.
    let both = BehaviorHolder {
        cookie: Some("session".into()),
        header: Some("x-session".into()),
    };
    refuses(|p| node(p).holder = Some(both), at, "and not both");
    let neither = |p: &mut Policy| node(p).holder = Some(BehaviorHolder::default());
    refuses(neither, at, "and not both");
}

#[test]
fn a_kind_is_a_short_name_in_small_letters() {
    let kind = "a kind has 1 to 32 small letters";
    for good in ["order", "o", "9lives", "line-item", &"k".repeat(32)] {
        let given = accepts(|p| {
            lists(p).gives[0].kind = good.into();
            asks(p).id.as_mut().unwrap().kind = Some(good.into());
        });
        assert_eq!(given.kinds, [good]);
    }
    for bad in [
        "",
        "Order",
        "-order",
        "line_item",
        "a b",
        "caf\u{e9}",
        &"k".repeat(33),
    ] {
        let given = |p: &mut Policy| {
            lists(p).gives[0].kind = bad.into();
            asks(p).id.as_mut().unwrap().kind = Some(bad.into());
        };
        refuses(given, "routes[orders].behavior.gives[0]", kind);
        refuses(given, "routes[order].behavior.id.kind", kind);
    }
}

#[test]
fn a_route_names_at_most_four_places_and_none_twice() {
    let places = ["/items/*/id", "/a", "/b/0", "/c/*"];
    let given = accepts(|p| {
        lists(p).gives = places.iter().map(|json| gives("order", json)).collect();
    });
    assert_eq!(given.routes[0].gives.len(), Limits::MAX_GIVES);
    assert_eq!(
        given.routes[0].gives[2].path,
        [Step::Key("b".into()), Step::Key("0".into())]
    );
    let at = "routes[orders].behavior.gives";
    let five = |p: &mut Policy| {
        lists(p).gives = (0..5).map(|n| gives("order", &format!("/p{n}"))).collect();
    };
    refuses(five, at, "at most 4 are allowed");
    let twice = |p: &mut Policy| lists(p).gives.push(gives("order", "/items/*/id"));
    refuses(twice, "routes[orders].behavior.gives[1]", "named twice");
    // The same pointer for another kind is another place.
    let given = accepts(|p| {
        lists(p).gives.push(gives("invoice", "/items/*/id"));
        asks(p).gives.push(gives("invoice", "/invoices/*"));
        p.routes.push(with(|_| {}).routes.remove(1));
        let last = p.routes.last_mut().unwrap();
        last.id = "invoice".into();
        last.matcher.path_prefix = Some("/v1/invoices/".into());
        let node = last.behavior.as_mut().unwrap();
        node.id.as_mut().unwrap().kind = Some("invoice".into());
    });
    assert_eq!(given.kinds, ["invoice", "order"]);
    // A kind is the place of its name in the sorted names.
    let kinds: Vec<u8> = given.routes[0].gives.iter().map(|g| g.kind).collect();
    assert_eq!(kinds, [1, 0]);
    assert_eq!(given.routes[1].asks, Some(1));
    assert_eq!(given.routes[2].asks, Some(0));
}

#[test]
fn a_pointer_is_checked_when_the_policy_is_compiled() {
    let at = "routes[orders].behavior.gives[0].json";
    for (bad, why) in [
        ("items", "starts with `/`"),
        ("", "starts with `/`"),
        ("/", "1 to 64 bytes"),
        ("/items//id", "1 to 64 bytes"),
        ("/a~2", "followed by `0` or `1`"),
        ("/a~", "followed by `0` or `1`"),
        ("/a\u{7}", "no control character"),
        ("/a/b/c/d/e/f/g/h/i", "at most 8 steps"),
    ] {
        refuses(|p| lists(p).gives[0].json = bad.into(), at, why);
    }
    let long = format!("/{}", "n".repeat(65));
    refuses(|p| lists(p).gives[0].json = long, at, "1 to 64 bytes");
    let given = accepts(|p| lists(p).gives[0].json = "/a~1b/~0/*".into());
    let steps = [Step::Key("a/b".into()), Step::Key("~".into()), Step::Any];
    assert_eq!(given.routes[0].gives[0].path, steps);
}

#[test]
fn the_routes_need_the_node_and_each_other() {
    let none = "the `behavior` block has no `given` node";
    let gone = |p: &mut Policy| p.behavior.as_mut().unwrap().given = None;
    refuses(gone, "routes[orders].behavior", none);
    refuses(gone, "routes[order].behavior", none);
    // A kind that is asked for is one that an answer gives.
    let never = |p: &mut Policy| lists(p).gives.clear();
    refuses(
        never,
        "routes[order].behavior.id.kind",
        "no route gives objects of the kind \"order\"",
    );
    let other = |p: &mut Policy| lists(p).gives[0].kind = "invoice".into();
    refuses(other, "routes[order].behavior.id.kind", "no route gives");
    // One that is given and never asked for is a warning: nothing is
    // checked against it.
    let unasked = with(|p| asks(p).id.as_mut().unwrap().kind = None);
    let found = warnings(&unasked);
    assert_eq!(found.len(), 1, "{found:#?}");
    assert!(found[0].starts_with(
        "routes[orders].behavior.gives: no route asks for objects of the kind \"order\""
    ));
    // A node that no route uses is a warning too, and so is an input of
    // the score without the node.
    let unused = with(|p| {
        lists(p).gives.clear();
        asks(p).id.as_mut().unwrap().kind = None;
    });
    let found = warnings(&unused);
    assert_eq!(found.len(), 1, "{found:#?}");
    assert!(found[0].starts_with("behavior.given: no route has a `gives` node"));
    let silent = with(|p| {
        p.behavior.as_mut().unwrap().given = None;
        lists(p).gives.clear();
        asks(p).id.as_mut().unwrap().kind = None;
    });
    let found = warnings(&silent);
    assert_eq!(found.len(), 2, "{found:#?}");
    for (one, input) in found.iter().zip(["object-foreign", "object-ungiven"]) {
        let start = format!("scoring.inputs[{input}]: the `behavior` block has no `given` node");
        assert!(one.starts_with(&start), "{one}");
    }
}

#[test]
fn an_answer_that_is_not_of_the_application_for_one_client_gives_nothing() {
    let at = "routes[orders].behavior.gives";
    let cached = |p: &mut Policy| {
        p.routes[0].cache_response = Some(CacheResponse {
            ttl: 60,
            max_bytes: None,
            content_types: vec!["application/json".into()],
            vary: Vec::new(),
        });
    };
    refuses(cached, at, "a route with `cache-response` gives nothing");
    // The route that only asks may have a cache: its answers are not read.
    let asked = with(|p| {
        p.routes[1].cache_response = Some(CacheResponse {
            ttl: 60,
            max_bytes: None,
            content_types: vec!["application/json".into()],
            vary: Vec::new(),
        });
    });
    let found = problems(&asked);
    assert!(
        !found.iter().any(|one| one.contains("gives nothing")),
        "{found:#?}"
    );
}

#[test]
fn a_policy_has_at_most_sixteen_kinds() {
    // Lists of four kinds each, and one route that asks for the first.
    let many = |count: usize| {
        with(|p| {
            let list = p.routes.remove(0);
            for start in (0..count).step_by(Limits::MAX_GIVES) {
                let mut route = list.clone();
                route.id = format!("list-{start}");
                route.matcher.path = Some(format!("/v1/list/{start}"));
                let kinds = start..count.min(start + Limits::MAX_GIVES);
                route.behavior.as_mut().unwrap().gives = kinds
                    .map(|n| gives(&format!("kind-{n:02}"), "/items/*/id"))
                    .collect();
                p.routes.push(route);
            }
            let node = p.routes[0].behavior.as_mut().unwrap();
            node.id.as_mut().unwrap().kind = Some("kind-00".into());
        })
    };
    let sixteen = many(Limits::MAX_KINDS);
    let found = problems(&sixteen);
    assert!(found.is_empty(), "{found:#?}");
    let compiled = compile(&sixteen, &fixtures()).unwrap();
    assert_eq!(compiled.given.unwrap().kinds.len(), 16);
    assert_problem(
        &many(Limits::MAX_KINDS + 1),
        "behavior.given",
        "at most 16 kinds are allowed, found 17",
    );
}

#[test]
fn the_hash_follows_every_part_of_it() {
    let hash = |policy: &Policy| policy_hash(&compile(policy, &fixtures()).unwrap()).unwrap();
    let usual = hash(&base());
    assert_eq!(usual, hash(&base()));
    // What is written out as its default is the same policy.
    let written = with(|p| {
        *node(p) = BehaviorGiven {
            keep: Some("24h".into()),
            memory: Some(16),
            max_bytes: Some(262_144),
            holder: None,
        };
    });
    assert_eq!(usual, hash(&written));
    let changes: [fn(&mut Policy); 6] = [
        |p| node(p).keep = Some("12h".into()),
        |p| node(p).memory = Some(8),
        |p| node(p).max_bytes = Some(65_536),
        |p| {
            node(p).holder = Some(BehaviorHolder {
                cookie: Some("session".into()),
                header: None,
            })
        },
        |p| lists(p).gives[0].json = "/items/*/number".into(),
        |p| asks(p).gives.push(gives("order", "/related/*")),
    ];
    let mut seen = vec![usual];
    for change in changes {
        let other = hash(&with(change));
        assert!(!seen.contains(&other));
        seen.push(other);
    }
}

#[test]
fn the_three_forms_say_the_same() {
    let policy = with(|p| {
        *node(p) = BehaviorGiven {
            keep: Some("12h".into()),
            memory: Some(8),
            max_bytes: Some(65_536),
            holder: Some(BehaviorHolder {
                cookie: None,
                header: Some("x-session".into()),
            }),
        };
        asks(p).gives.push(gives("order", "/related/*"));
    });
    for format in [Format::Kdl, Format::Json, Format::Toml] {
        let text = formats::serialize(format, &policy).unwrap();
        let back = formats::parse(format, &text).unwrap();
        assert_eq!(back, policy, "{format:?}\n{text}");
    }
    // The writer leaves the quotes off a text that reads the same without.
    let kdl = formats::serialize(Format::Kdl, &policy).unwrap();
    for part in [
        "    given keep=\"12h\" memory=8 max-bytes=65536 {\n        holder header=x-session\n    }\n",
        "        gives order json=\"/items/*/id\"\n",
        "        id segment=3 kind=order\n        gives order json=\"/related/*\"\n",
    ] {
        assert!(kdl.contains(part), "{part}\n{kdl}");
    }
}
