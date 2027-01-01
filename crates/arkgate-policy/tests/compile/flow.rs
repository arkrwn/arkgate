//! The `flow` blocks: one policy that uses everything, every
//! check with the exact text of its diagnostic, every bound at its limit
//! and one beyond, hostile ids, and what the shape depends on.

use arkgate_config::{Format, formats};
use arkgate_engine::decision::Mode as CompiledMode;
use arkgate_engine::ir::Flow as Limits;
use arkgate_policy::compile::compile_with_warnings;
use sha2::{Digest, Sha256};

use super::*;

const KDL: &str = r#"schema-version 1
route "cart" {
    match method="POST" path="/v1/cart"
    upstream "app"
    on-engine-error "fail-closed"
}
route "express" {
    match method="POST" path="/v1/express"
    upstream "app"
    on-engine-error "fail-closed"
}
route "confirm" {
    match method="POST" path="/v1/confirm"
    upstream "app"
    on-engine-error "fail-closed"
}
route "submit" {
    match method="POST" path="/v1/submit"
    upstream "app"
    on-engine-error "fail-closed"
}
route "cancel" {
    match method="POST" path="/v1/cancel"
    upstream "app"
    on-engine-error "fail-closed"
}
route "spare" {
    match method="POST" path="/v1/spare"
    upstream "app"
    on-engine-error "fail-closed"
}
flow "checkout" {
    mode "enforce"
    bind "subject"
    carrier "header"
    expires "15m"
    reject status=409
    step "start" route="cart" { at 80 120 }
    step "fast" route="express" { at 80 240 }
    step "confirm" route="confirm" {
        after "start"
        after "fast"
        at 320 120
    }
    step "submit" route="submit" { after "confirm" "start"; after "fast" "confirm"; once; end; success 201 200 201; at 560 120 }
    step "cancel" route="cancel" { after "start"; after "fast"; end }
}
"#;

const JSON: &str = r#"{
  "schema-version": 1,
  "routes": [
    {"id": "cart", "match": {"methods": ["POST"], "path": "/v1/cart"}, "upstream": "app", "on-engine-error": "fail-closed"},
    {"id": "express", "match": {"methods": ["POST"], "path": "/v1/express"}, "upstream": "app", "on-engine-error": "fail-closed"},
    {"id": "confirm", "match": {"methods": ["POST"], "path": "/v1/confirm"}, "upstream": "app", "on-engine-error": "fail-closed"},
    {"id": "submit", "match": {"methods": ["POST"], "path": "/v1/submit"}, "upstream": "app", "on-engine-error": "fail-closed"},
    {"id": "cancel", "match": {"methods": ["POST"], "path": "/v1/cancel"}, "upstream": "app", "on-engine-error": "fail-closed"},
    {"id": "spare", "match": {"methods": ["POST"], "path": "/v1/spare"}, "upstream": "app", "on-engine-error": "fail-closed"}
  ],
  "flows": [{
    "id": "checkout", "mode": "enforce", "bind": "subject", "carrier": "header",
    "expires": "900s", "reject": {"status": 409},
    "steps": [
      {"id": "start", "route": "cart"},
      {"id": "fast", "route": "express", "at": [1, 2]},
      {"id": "confirm", "route": "confirm", "after": [["start"], ["fast"]]},
      {"id": "submit", "route": "submit", "after": [["start", "confirm"], ["confirm", "fast"]],
       "once": true, "end": true, "success": [200, 201]},
      {"id": "cancel", "route": "cancel", "after": [["start"], ["fast"]], "end": true}
    ]
  }]
}"#;

fn base() -> Policy {
    formats::parse(Format::Kdl, KDL).unwrap()
}

/// The base policy after `change`.
fn with(change: impl FnOnce(&mut Policy)) -> Policy {
    let mut policy = base();
    change(&mut policy);
    policy
}

fn flow(policy: &mut Policy) -> &mut Flow {
    &mut policy.flows[0]
}

/// The step `id` of the first flow.
fn step<'p>(policy: &'p mut Policy, id: &str) -> &'p mut FlowStep {
    let steps = &mut policy.flows[0].steps;
    steps.iter_mut().find(|step| step.id == id).unwrap()
}

fn route_of<'p>(policy: &'p mut Policy, id: &str) -> &'p mut Route {
    policy
        .routes
        .iter_mut()
        .find(|route| route.id == id)
        .unwrap()
}

fn accepts(change: impl FnOnce(&mut Policy)) -> ir::Flow {
    let policy = with(change);
    let found = problems(&policy);
    assert!(found.is_empty(), "{found:#?}");
    compile(&policy, &fixtures()).unwrap().flows.remove(0)
}

/// The policy is refused with exactly this diagnostic among its problems.
fn refuses(change: impl FnOnce(&mut Policy), location: &str, message: &str) {
    let found = problems(&with(change));
    let wanted = format!("{location}: {message}");
    assert!(found.contains(&wanted), "expected {wanted:?} in {found:#?}");
}

/// The policy is refused with this diagnostic and no other.
fn refuses_only(change: impl FnOnce(&mut Policy), location: &str, message: &str) {
    let found = problems(&with(change));
    assert_eq!(found, [format!("{location}: {message}")]);
}

/// A flow `id` of `steps` entry steps on routes of their own, which the
/// policy gets too. Step `n` is `s<n>` on route `<id>-r<n>`.
fn add_flow(policy: &mut Policy, id: &str, steps: usize) {
    let steps = (0..steps).map(|n| {
        let route_id = format!("{id}-r{n}");
        policy.routes.push(route(&route_id));
        FlowStep {
            id: format!("s{n}"),
            route: route_id,
            after: Vec::new(),
            once: false,
            end: false,
            success: Vec::new(),
            at: None,
            gap: None,
            values: Vec::new(),
            tries: None,
        }
    });
    let flow = Flow {
        id: id.into(),
        mode: Mode::Shadow,
        bind: FlowBind::Ticket,
        carrier: FlowCarrier::Cookie,
        expires: "1m".into(),
        reject: None,
        steps: steps.collect(),
        decoy: None,
        pin: Vec::new(),
        strikes: None,
        scope: Default::default(),
        on_store_error: None,
        budget: None,
        guards: Vec::new(),
    };
    policy.flows.push(flow);
}

const FLOW: &str = "flow \"checkout\"";
const SUBMIT: &str = "flow \"checkout\" step \"submit\"";
const ID: &str = "is 1 to 48 characters of a-z, 0-9 and -, starting with a letter";

fn names(line: &[&str]) -> Vec<String> {
    line.iter().map(|name| (*name).to_string()).collect()
}

#[test]
fn a_flow_with_every_feature_compiles() {
    let (compiled, warnings) = compile_with_warnings(&base(), &fixtures()).unwrap();
    assert!(warnings.is_empty(), "{warnings:#?}");
    assert_eq!(compiled.flows.len(), 1);
    let flow = &compiled.flows[0];
    assert_eq!(flow.id, "checkout");
    assert_eq!(flow.mode, CompiledMode::Enforce);
    assert_eq!(flow.bind, ir::FlowBind::Subject);
    assert_eq!(flow.carrier, ir::FlowCarrier::Header);
    assert_eq!((flow.expires_s, flow.status), (900, 409));
    let step = |id: &str, route: &str, after: &[&[u8]], once, end, success: &[u16]| ir::FlowStep {
        id: id.into(),
        route: route.into(),
        after: after.iter().map(|line| line.to_vec()).collect(),
        once,
        end,
        success: success.to_vec(),
        gap_min_s: None,
        gap_max_s: None,
        values: Vec::new(),
        tries: None,
    };
    assert_eq!(
        flow.steps,
        [
            // Two entry steps.
            step("start", "cart", &[], false, false, &[]),
            step("fast", "express", &[], false, false, &[]),
            step("confirm", "confirm", &[&[0], &[1]], false, false, &[]),
            // Each line sorted, the lines in the order of the policy, and
            // the statuses sorted and once each.
            step(
                "submit",
                "submit",
                &[&[0, 2], &[1, 2]],
                true,
                true,
                &[200, 201]
            ),
            step("cancel", "cancel", &[&[0], &[1]], false, true, &[]),
        ]
    );
    // A route outside the flow stays outside it.
    assert!(flow.steps.iter().all(|step| step.route != "spare"));
}

#[test]
fn defaults_are_the_ticket_the_cookie_and_403() {
    let flow = accepts(|p| {
        let flow = flow(p);
        flow.bind = FlowBind::default();
        flow.carrier = FlowCarrier::default();
        flow.reject = None;
        flow.mode = Mode::Shadow;
    });
    assert_eq!(flow.bind, ir::FlowBind::Ticket);
    assert_eq!(flow.carrier, ir::FlowCarrier::Cookie);
    assert_eq!(flow.status, Limits::DEFAULT_STATUS);
    assert_eq!(flow.status, 403);
    assert_eq!(flow.mode, CompiledMode::Shadow);
}

#[test]
fn every_format_compiles_to_the_same_flow() {
    let kdl = compile(&base(), &fixtures()).unwrap();
    let json = compile(&formats::parse(Format::Json, JSON).unwrap(), &fixtures()).unwrap();
    // The JSON form writes 900s for 15m, other positions and the names of
    // a line in another order: none of that is in the compiled form.
    assert_eq!(kdl.flows, json.flows);
    assert_eq!(policy_hash(&kdl).unwrap(), policy_hash(&json).unwrap());
    for format in [Format::Kdl, Format::Json, Format::Toml] {
        let text = formats::serialize(format, &base()).unwrap();
        let again = formats::parse(format, &text).unwrap();
        assert_eq!(again, base(), "{format:?}");
    }
}

#[test]
fn a_policy_without_a_flow_serializes_without_the_field() {
    let policy = with(|p| p.flows.clear());
    let compiled = compile(&policy, &fixtures()).unwrap();
    assert!(compiled.flows.is_empty());
    assert!(!serde_json::to_string(&compiled).unwrap().contains("flows"));
    let with_flow = serde_json::to_string(&compile(&base(), &fixtures()).unwrap()).unwrap();
    assert!(with_flow.contains("\"flows\":[{\"id\":\"checkout\""));
    // A flow changes the hash: a proxy can tell that the policy has one.
    let (plain, flowed) = (policy_hash(&compiled), compile(&base(), &fixtures()));
    assert_ne!(plain.unwrap(), policy_hash(&flowed.unwrap()).unwrap());
}

#[test]
fn the_shape_is_the_contract_form_of_the_id_and_the_steps() {
    let canonical = concat!(
        r#"["checkout",[["start","cart",[],false,false,[]],"#,
        r#"["fast","express",[],false,false,[]],"#,
        r#"["confirm","confirm",[[0],[1]],false,false,[]],"#,
        r#"["submit","submit",[[0,2],[1,2]],true,true,[200,201]],"#,
        r#"["cancel","cancel",[[0],[1]],false,true,[]]]]"#,
    );
    let digest = Sha256::digest(canonical.as_bytes());
    let head = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]);
    assert_eq!(accepts(|_| {}).shape, head);
    // Pinned: a build that computes another value makes every ticket that
    // is out there unusable.
    assert_eq!(head, 0xb6d0_400d);
}

#[test]
fn mode_expires_reject_and_positions_are_not_in_the_shape() {
    let shape = accepts(|_| {}).shape;
    let same: [fn(&mut Policy); 9] = [
        |p| flow(p).mode = Mode::Shadow,
        |p| flow(p).expires = "24h".into(),
        |p| flow(p).reject = None,
        |p| flow(p).reject = Some(FlowReject { status: 400 }),
        |p| step(p, "start").at = Some([0, 10_000]),
        |p| step(p, "submit").at = None,
        |p| flow(p).bind = FlowBind::Ticket,
        |p| flow(p).carrier = FlowCarrier::Cookie,
        // The order of the names in a line and a status listed twice.
        |p| {
            step(p, "submit").after[0].reverse();
            step(p, "submit").success = vec![200, 201, 200];
        },
    ];
    for change in same {
        assert_eq!(accepts(change).shape, shape);
    }
    // A moved card changes nothing at all: not the flow and not the hash.
    let moved = with(|p| step(p, "confirm").at = Some([9, 9]));
    let (before, after) = (compile(&base(), &fixtures()), compile(&moved, &fixtures()));
    assert_eq!(before, after);
    // The mode is in the hash of the policy and not in the shape.
    let shadow = compile(&with(|p| flow(p).mode = Mode::Shadow), &fixtures()).unwrap();
    assert_ne!(policy_hash(&shadow), policy_hash(&before.unwrap()));
}

#[test]
fn the_id_the_routes_and_the_rule_of_every_step_are_in_the_shape() {
    let shape = accepts(|_| {}).shape;
    let other: [fn(&mut Policy); 13] = [
        |p| flow(p).id = "checkout-2".into(),
        |p| step(p, "cancel").id = "abort".into(),
        |p| step(p, "cancel").route = "spare".into(),
        |p| step(p, "cancel").after = vec![names(&["start"])],
        |p| step(p, "cancel").after = vec![names(&["fast"]), names(&["start"])],
        |p| step(p, "cancel").after[0] = names(&["start", "confirm"]),
        |p| step(p, "confirm").once = true,
        |p| step(p, "submit").once = false,
        |p| step(p, "confirm").end = true,
        |p| step(p, "submit").end = false,
        |p| step(p, "submit").success = vec![200],
        |p| step(p, "confirm").success = vec![204],
        |p| flow(p).steps.swap(3, 4),
    ];
    let mut seen = vec![shape];
    for change in other {
        let changed = accepts(change).shape;
        assert!(!seen.contains(&changed), "{changed:08x} in {seen:08x?}");
        seen.push(changed);
    }
    // A step more or a step less.
    let more = accepts(|p| {
        p.flows[0].steps.push(FlowStep {
            id: "extra".into(),
            route: "spare".into(),
            after: vec![names(&["start"])],
            once: false,
            end: false,
            success: Vec::new(),
            at: None,
            gap: None,
            values: Vec::new(),
            tries: None,
        });
    });
    let less = accepts(|p| {
        p.flows[0].steps.pop();
    });
    assert!(!seen.contains(&more.shape) && !seen.contains(&less.shape));
}

#[test]
fn a_flow_has_no_default_mode() {
    let kdl = KDL.replacen("    mode \"enforce\"\n", "", 1);
    let error = formats::parse(Format::Kdl, &kdl).unwrap_err().to_string();
    assert!(error.contains("`flow` is missing `mode`"), "{error}");
    let json = JSON.replacen("\"mode\": \"enforce\", ", "", 1);
    assert_ne!(json, JSON);
    let error = formats::parse(Format::Json, &json).unwrap_err().to_string();
    assert!(error.contains("missing field `mode`"), "{error}");
    let kdl = KDL.replacen("    expires \"15m\"\n", "", 1);
    let error = formats::parse(Format::Kdl, &kdl).unwrap_err().to_string();
    assert!(error.contains("`flow` is missing `expires`"), "{error}");
}

#[test]
fn at_most_16_flows() {
    let many = |flows: usize| {
        with(|p| {
            for n in 1..flows {
                add_flow(p, &format!("f{n}"), 1);
            }
        })
    };
    assert_eq!(Limits::MAX_FLOWS, 16);
    let compiled = compile(&many(16), &fixtures()).unwrap();
    assert_eq!(compiled.flows.len(), 16);
    assert_eq!(problems(&many(17)), ["flows: at most 16 flows, found 17"]);
}

#[test]
fn at_most_32_steps_in_a_flow() {
    let many = |steps: usize| {
        with(|p| {
            p.flows.clear();
            add_flow(p, "long", steps);
        })
    };
    assert_eq!(Limits::MAX_STEPS, 32);
    let compiled = compile(&many(32), &fixtures()).unwrap();
    assert_eq!(compiled.flows[0].steps.len(), 32);
    // The last step has the last bit of the set.
    let last = with(|p| {
        p.flows.clear();
        add_flow(p, "long", 32);
        p.flows[0].steps[0].after = vec![names(&["s31"])];
    });
    assert_eq!(
        compile(&last, &fixtures()).unwrap().flows[0].steps[0].after,
        [[31]]
    );
    assert_eq!(
        problems(&many(33)),
        ["flow \"long\": at most 32 steps in a flow, found 33"]
    );
}

#[test]
fn a_flow_needs_a_step_and_an_entry_step() {
    refuses_only(|p| flow(p).steps.clear(), FLOW, "the flow has no step");
    // A cycle of two steps and nothing else.
    refuses_only(
        |p| {
            let flow = flow(p);
            flow.steps.truncate(2);
            flow.steps[0].after = vec![names(&["fast"])];
            flow.steps[1].after = vec![names(&["start"])];
        },
        FLOW,
        "the flow has no entry step: one step has to be without `after`",
    );
}

#[test]
fn every_step_can_be_reached_from_an_entry_step() {
    const UNREACHABLE: &str = "the step cannot be reached from an entry step";
    // A cycle of two steps beside an entry step, and a step behind it.
    let cycle = with(|p| {
        step(p, "confirm").after = vec![names(&["submit"])];
        step(p, "submit").after = vec![names(&["confirm"])];
        step(p, "cancel").after = vec![names(&["submit", "start"])];
    });
    assert_eq!(
        problems(&cycle),
        [
            format!("flow \"checkout\" step \"confirm\": {UNREACHABLE}"),
            format!("{SUBMIT}: {UNREACHABLE}"),
            format!("flow \"checkout\" step \"cancel\": {UNREACHABLE}"),
        ]
    );
    // One line that holds is enough, also when it comes second and when
    // the step it needs stands later in the policy.
    accepts(|p| step(p, "confirm").after = vec![names(&["submit"]), names(&["cancel"])]);
    // A line needs all of its steps.
    refuses(
        |p| {
            step(p, "confirm").after = vec![names(&["start", "submit"])];
        },
        "flow \"checkout\" step \"confirm\"",
        UNREACHABLE,
    );
}

#[test]
fn a_step_does_not_require_itself() {
    refuses_only(
        |p| step(p, "submit").after = vec![names(&["submit"])],
        SUBMIT,
        "the step requires itself",
    );
    // Not beside other steps and not in one of several lines either.
    refuses_only(
        |p| step(p, "submit").after = vec![names(&["confirm"]), names(&["start", "submit"])],
        SUBMIT,
        "the step requires itself",
    );
}

#[test]
fn after_names_steps_of_the_same_flow_once_in_a_line() {
    refuses_only(
        |p| step(p, "submit").after = vec![names(&["paid"])],
        SUBMIT,
        "`after` names \"paid\", which is not a step of this flow",
    );
    // The id of a route is not the id of a step.
    refuses(
        |p| step(p, "submit").after = vec![names(&["cart"])],
        SUBMIT,
        "`after` names \"cart\", which is not a step of this flow",
    );
    // A step of another flow is not a step of this one.
    refuses(
        |p| {
            add_flow(p, "other", 1);
            step(p, "submit").after = vec![names(&["s0"])];
        },
        SUBMIT,
        "`after` names \"s0\", which is not a step of this flow",
    );
    refuses_only(
        |p| step(p, "submit").after = vec![names(&["confirm", "start", "confirm"])],
        SUBMIT,
        "`after` names \"confirm\" twice in one line",
    );
    // JSON and TOML can write a line without a step. KDL cannot.
    refuses(
        |p| step(p, "submit").after = vec![Vec::new()],
        SUBMIT,
        "an `after` line names no step",
    );
    // The same step in two lines is two alternatives, not a repetition.
    accepts(|p| step(p, "submit").after = vec![names(&["confirm"]), names(&["confirm", "fast"])]);
}

#[test]
fn at_most_4_after_lines_of_8_steps() {
    assert_eq!((Limits::MAX_ALTERNATIVES, Limits::MAX_REQUIRED), (4, 8));
    let lines = |count: usize| {
        move |p: &mut Policy| {
            let all = ["start", "fast", "confirm", "cancel", "start"];
            step(p, "submit").after = all[..count].iter().map(|n| names(&[*n])).collect();
        }
    };
    assert_eq!(accepts(lines(4)).steps[3].after.len(), 4);
    refuses_only(
        lines(5),
        SUBMIT,
        "at most 4 `after` lines in a step, found 5",
    );

    let line = |count: usize| {
        move |p: &mut Policy| {
            p.flows.clear();
            add_flow(p, "wide", 10);
            let all: Vec<String> = (0..count).map(|n| format!("s{n}")).collect();
            p.flows[0].steps[9].after = vec![all];
        }
    };
    assert_eq!(accepts(line(8)).steps[9].after, [[0, 1, 2, 3, 4, 5, 6, 7]]);
    refuses_only(
        line(9),
        "flow \"wide\" step \"s9\"",
        "at most 8 steps in an `after` line, found 9",
    );
}

#[test]
fn at_most_8_success_statuses_of_100_to_599() {
    assert_eq!(Limits::MAX_SUCCESS, 8);
    let eight = vec![100, 200, 201, 202, 204, 302, 404, 599];
    let flow =
        accepts(|p| step(p, "submit").success = vec![599, 404, 302, 204, 202, 201, 200, 100]);
    assert_eq!(flow.steps[3].success, eight);
    let nine = [eight.clone(), vec![206]].concat();
    refuses_only(
        move |p| step(p, "submit").success = nine,
        SUBMIT,
        "at most 8 `success` statuses, found 9",
    );
    // The bound is on what is written, a status twice included.
    refuses_only(
        |p| step(p, "submit").success = vec![200; 9],
        SUBMIT,
        "at most 8 `success` statuses, found 9",
    );
    for (status, message) in [
        (99, "success status 99 is outside 100 to 599"),
        (600, "success status 600 is outside 100 to 599"),
        (0, "success status 0 is outside 100 to 599"),
        (65_535, "success status 65535 is outside 100 to 599"),
    ] {
        refuses_only(
            |p| step(p, "submit").success = vec![200, status],
            SUBMIT,
            message,
        );
    }
}

#[test]
fn an_id_is_1_to_48_lower_case_letters_digits_and_hyphens() {
    let longest = "a".repeat(48);
    for id in ["a", "a-", "a1", "checkout-v2", "x--y", longest.as_str()] {
        assert_eq!(accepts(|p| flow(p).id = id.into()).id, id);
        assert_eq!(
            accepts(|p| step(p, "cancel").id = id.into()).steps[4].id,
            id
        );
    }
    let too_long = "a".repeat(49);
    for id in [
        "",
        too_long.as_str(),
        "Checkout",
        "checkOut",
        "check/out",
        "check\"out",
        "check\nout",
        "check out",
        "check_out",
        "check.out",
        "check;out",
        "1checkout",
        "-checkout",
        "caf\u{e9}",
        "check\0out",
        "check\u{202e}out",
        "checkout\r\nset-cookie: a=b",
    ] {
        let found = problems(&with(|p| flow(p).id = id.into()));
        assert_eq!(found.len(), 1, "{id:?}: {found:#?}");
        assert!(found[0].starts_with("flow \""), "{id:?}: {found:#?}");
        assert!(
            found[0].ends_with(&format!(": the id of a flow {ID}")),
            "{found:#?}"
        );
        let found = problems(&with(|p| step(p, "cancel").id = id.into()));
        assert_eq!(found.len(), 1, "{id:?}: {found:#?}");
        assert!(
            found[0].starts_with("flow \"checkout\" step \""),
            "{found:#?}"
        );
        assert!(
            found[0].ends_with(&format!(": the id of a step {ID}")),
            "{found:#?}"
        );
    }
}

#[test]
fn a_hostile_text_is_shown_escaped_and_cut() {
    // A quote and a line break cannot end the location or start a line.
    refuses_only(
        |p| flow(p).id = "a\" step \"b\nflow \"c".into(),
        r#"flow "a\" step \"b\nflow \"c""#,
        &format!("the id of a flow {ID}"),
    );
    // 48 characters of an id are shown, however long it is.
    let long = "A".repeat(1 << 20);
    let found = problems(&with(|p| {
        flow(p).id = long.clone();
        step(p, "start").id = long.clone();
        step(p, "fast").route = long.clone();
        step(p, "confirm").after = vec![vec![long.clone()]];
        flow(p).expires = long.clone();
    }));
    assert!(found.len() >= 5, "{found:#?}");
    let shown = format!("\"{}\"...", "A".repeat(48));
    for problem in &found {
        assert!(problem.len() < 400, "{}", problem.len());
        assert!(!problem.contains(&"A".repeat(49)), "{problem}");
    }
    assert!(found[0].starts_with(&format!("flow {shown}: the id of a flow")));
    let route = format!("flow {shown} step \"fast\": route {shown} does not exist");
    assert!(found.contains(&route), "{found:#?}");
    // Text that changes the direction of reading is shown as its code.
    refuses(
        |p| step(p, "submit").route = "sub\u{202e}mit".into(),
        SUBMIT,
        "route \"sub\\u{202e}mit\" does not exist",
    );
}

#[test]
fn ids_are_unique() {
    refuses_only(
        |p| {
            add_flow(p, "checkout", 1);
        },
        FLOW,
        "the flow id is used more than once",
    );
    refuses_only(
        |p| {
            step(p, "cancel").after = vec![names(&["fast"])];
            step(p, "cancel").id = "start".into();
        },
        "flow \"checkout\" step \"start\"",
        "the step id is used more than once in this flow",
    );
    // The same step id in two flows is two steps.
    accepts(|p| {
        add_flow(p, "other", 1);
        p.flows[1].steps[0].id = "start".into();
    });
    // `after` means the first step of an id that is there twice.
    let twice = with(|p| {
        step(p, "cancel").after = vec![names(&["fast"])];
        step(p, "cancel").id = "start".into();
        step(p, "submit").after = vec![names(&["start"])];
    });
    let found = problems(&twice);
    assert_eq!(found.len(), 1, "{found:#?}");
}

#[test]
fn a_step_names_a_route_that_exists() {
    refuses_only(
        |p| step(p, "submit").route = "checkout-submit".into(),
        SUBMIT,
        "route \"checkout-submit\" does not exist",
    );
    refuses_only(
        |p| step(p, "submit").route = String::new(),
        SUBMIT,
        "route \"\" does not exist",
    );
    // A path is not the id of a route.
    refuses(
        |p| step(p, "submit").route = "/v1/submit".into(),
        SUBMIT,
        "route \"/v1/submit\" does not exist",
    );
}

#[test]
fn a_route_is_a_step_of_one_flow_once() {
    const ONE: &str = "a route is a step of at most one flow, and at most once";
    refuses_only(
        |p| step(p, "submit").route = "cart".into(),
        SUBMIT,
        &format!("route \"cart\" is already step \"start\" of flow \"checkout\": {ONE}"),
    );
    refuses_only(
        |p| {
            add_flow(p, "other", 2);
            p.flows[1].steps[1].route = "confirm".into();
        },
        "flow \"other\" step \"s1\"",
        &format!("route \"confirm\" is already step \"confirm\" of flow \"checkout\": {ONE}"),
    );
}

#[test]
fn a_step_route_names_its_method() {
    const WHY: &str = "matches every method: a step needs a route that names its method";
    // Without a method the route takes HEAD, OPTIONS and GET too, and an
    // answer to one of them would complete the step.
    refuses_only(
        |p| route_of(p, "submit").matcher.methods.clear(),
        SUBMIT,
        &format!("route \"submit\" {WHY}"),
    );
    // An entry step is no exception: it starts a journey.
    refuses_only(
        |p| route_of(p, "cart").matcher.methods.clear(),
        "flow \"checkout\" step \"start\"",
        &format!("route \"cart\" {WHY}"),
    );
    // Neither a host nor a path stands for the method.
    refuses_only(
        |p| {
            let matcher = &mut route_of(p, "submit").matcher;
            matcher.methods.clear();
            matcher.host = Some("shop.example.com".into());
        },
        SUBMIT,
        &format!("route \"submit\" {WHY}"),
    );
    // In every format: `match path=` alone, and a list without a method.
    let kdl = KDL.replacen(
        "match method=\"POST\" path=\"/v1/submit\"",
        "match path=\"/v1/submit\"",
        1,
    );
    assert_ne!(kdl, KDL);
    let policy = formats::parse(Format::Kdl, &kdl).unwrap();
    assert_eq!(
        problems(&policy),
        [format!("{SUBMIT}: route \"submit\" {WHY}")]
    );
    let json = JSON.replacen(
        "{\"methods\": [\"POST\"], \"path\": \"/v1/submit\"}",
        "{\"methods\": [], \"path\": \"/v1/submit\"}",
        1,
    );
    assert_ne!(json, JSON);
    let policy = formats::parse(Format::Json, &json).unwrap();
    assert_eq!(
        problems(&policy),
        [format!("{SUBMIT}: route \"submit\" {WHY}")]
    );
    // One method or several: each of them is named.
    accepts(|p| route_of(p, "submit").matcher.methods = vec!["PUT".into()]);
    accepts(|p| route_of(p, "submit").matcher.methods = vec!["POST".into(), "PUT".into()]);
    let kdl = KDL.replacen(
        "match method=\"POST\" path=\"/v1/submit\"",
        "match path=\"/v1/submit\" { methods \"POST\" \"PATCH\" }",
        1,
    );
    let policy = formats::parse(Format::Kdl, &kdl).unwrap();
    assert!(problems(&policy).is_empty());
    // A route that is no step may still take every method.
    accepts(|p| route_of(p, "spare").matcher.methods.clear());
    // A method that is no method is refused where it always was, once.
    let found = problems(&with(|p| {
        route_of(p, "submit").matcher.methods = vec![String::new()]
    }));
    assert_eq!(found, ["routes[submit].match: invalid method ``"]);
}

#[test]
fn a_step_route_forwards_one_request_and_takes_one_answer() {
    const WHY: &str =
        "a step needs a route that forwards one request and takes one answer of the upstream";
    refuses(
        |p| route_of(p, "submit").cache_response = Some(cache(60, &["application/json"], &[])),
        SUBMIT,
        &format!("route \"submit\" has `cache-response`: {WHY}"),
    );
    refuses(
        |p| route_of(p, "submit").aggregate_response = Some(aggregate()),
        SUBMIT,
        &format!("route \"submit\" has `aggregate-response`: {WHY}"),
    );
    refuses(
        |p| route_of(p, "submit").ws_message = Some(ws()),
        SUBMIT,
        &format!("route \"submit\" has `ws-message`: {WHY}"),
    );
    // On a route that is no step they are what they always were.
    let found = problems(&with(|p| route_of(p, "spare").ws_message = Some(ws())));
    assert!(
        found.iter().all(|problem| !problem.starts_with("flow")),
        "{found:#?}"
    );
}

#[test]
fn expires_is_10_seconds_to_24_hours_in_whole_seconds() {
    assert_eq!((Limits::MIN_EXPIRES_S, Limits::MAX_EXPIRES_S), (10, 86_400));
    for (text, seconds) in [
        ("10s", 10),
        ("10000ms", 10),
        ("11s", 11),
        ("1m", 60),
        ("15m", 900),
        ("1h", 3600),
        ("1440m", 86_400),
        ("86400s", 86_400),
        ("24h", 86_400),
    ] {
        assert_eq!(
            accepts(|p| flow(p).expires = text.into()).expires_s,
            seconds
        );
    }
    for text in [
        "9s",
        "1s",
        "9999ms",
        "86401s",
        "1441m",
        "25h",
        "4294967296s",
    ] {
        let message = format!("`expires` \"{text}\" is outside 10s to 24h");
        refuses(|p| flow(p).expires = text.into(), FLOW, &message);
    }
    refuses_only(
        |p| flow(p).expires = "10500ms".into(),
        FLOW,
        "`expires` \"10500ms\" is not in whole seconds",
    );
    // Not whole seconds and too short are two problems, and both are told.
    let found = problems(&with(|p| flow(p).expires = "1500ms".into()));
    assert_eq!(found.len(), 2, "{found:#?}");
    for text in [
        "",
        "15",
        "m",
        "15 m",
        "15min",
        "-15m",
        "1.5h",
        "1d",
        "0s",
        "15M",
        " 15m",
        "99999999999999999999h",
        "18446744073709551615h",
    ] {
        let message = format!(
            "`expires` \"{text}\" is not a duration of 10s to 24h: use a whole number followed by s, m or h"
        );
        refuses_only(|p| flow(p).expires = text.into(), FLOW, &message);
    }
}

#[test]
fn reject_is_a_status_of_400_to_499() {
    for status in [400, 403, 404, 429, 499] {
        let reject = Some(FlowReject { status });
        assert_eq!(accepts(|p| flow(p).reject = reject).status, status);
    }
    for status in [0, 200, 302, 399, 500, 503, 65_535] {
        let message = format!("reject status {status} is outside 400 to 499");
        refuses_only(
            |p| flow(p).reject = Some(FlowReject { status }),
            FLOW,
            &message,
        );
    }
}

#[test]
fn a_position_is_0_to_10000() {
    accepts(|p| step(p, "submit").at = Some([0, 0]));
    accepts(|p| step(p, "submit").at = Some([10_000, 10_000]));
    refuses_only(
        |p| step(p, "submit").at = Some([10_001, 0]),
        SUBMIT,
        "`at` 10001 is outside 0 to 10000",
    );
    refuses_only(
        |p| step(p, "submit").at = Some([0, 65_535]),
        SUBMIT,
        "`at` 65535 is outside 0 to 10000",
    );
    // A position below zero is no position: no format reads it.
    let kdl = KDL.replacen("at 560 120", "at -1 120", 1);
    assert_ne!(kdl, KDL);
    let error = formats::parse(Format::Kdl, &kdl).unwrap_err().to_string();
    assert!(error.contains("number -1 is out of range"), "{error}");
    let json = JSON.replacen("\"at\": [1, 2]", "\"at\": [-1, 2]", 1);
    assert_ne!(json, JSON);
    assert!(formats::parse(Format::Json, &json).is_err());
    let kdl = KDL.replacen("at 560 120", "at 10001 120", 1);
    let policy = formats::parse(Format::Kdl, &kdl).unwrap();
    assert_eq!(
        problems(&policy),
        [format!("{SUBMIT}: `at` 10001 is outside 0 to 10000")]
    );
}

#[test]
fn once_on_an_entry_step_is_a_warning() {
    let policy = with(|p| step(p, "start").once = true);
    let (compiled, warnings) = compile_with_warnings(&policy, &fixtures()).unwrap();
    assert!(compiled.flows[0].steps[0].once);
    assert_eq!(warnings.len(), 1, "{warnings:#?}");
    assert_eq!(warnings[0].location, "flow \"checkout\" step \"start\"");
    assert_eq!(
        warnings[0].message,
        "`once` has no effect on an entry step: an entry step always passes"
    );
}

#[test]
fn every_problem_of_a_flow_is_told_at_once() {
    let found = problems(&with(|p| {
        flow(p).expires = "5s".into();
        flow(p).reject = Some(FlowReject { status: 500 });
        step(p, "fast").route = "nowhere".into();
        step(p, "confirm").success = vec![99];
        step(p, "submit").after = vec![names(&["paid"])];
        step(p, "cancel").at = Some([20_000, 0]);
        add_flow(p, "Second", 1);
    }));
    assert_eq!(
        found,
        [
            "flow \"checkout\": `expires` \"5s\" is outside 10s to 24h",
            "flow \"checkout\": reject status 500 is outside 400 to 499",
            "flow \"checkout\" step \"fast\": route \"nowhere\" does not exist",
            "flow \"checkout\" step \"confirm\": success status 99 is outside 100 to 599",
            "flow \"checkout\" step \"submit\": `after` names \"paid\", which is not a step of this flow",
            "flow \"checkout\" step \"cancel\": `at` 20000 is outside 0 to 10000",
            &format!("flow \"Second\": the id of a flow {ID}"),
        ]
    );
}

/// A policy far beyond every bound is refused with a number of problems
/// that the bounds fix, not the size of the policy.
#[test]
fn a_policy_beyond_every_bound_gives_a_bounded_answer() {
    let policy = with(|p| {
        p.flows.clear();
        for n in 0..40 {
            let wide: Vec<String> = (0..12).map(|n| format!("nobody-{n}")).collect();
            let steps = (0..40).map(|step| FlowStep {
                id: format!("S{step}"),
                route: format!("no-route-{step}"),
                after: vec![wide.clone(); 6],
                once: true,
                end: true,
                success: (0..20).collect(),
                at: Some([65_535, 65_535]),
                gap: None,
                values: Vec::new(),
                tries: None,
            });
            p.flows.push(Flow {
                id: format!("F{n}"),
                mode: Mode::Enforce,
                bind: FlowBind::Subject,
                carrier: FlowCarrier::Header,
                expires: "0s".into(),
                reject: Some(FlowReject { status: 200 }),
                steps: steps.collect(),
                decoy: None,
                pin: Vec::new(),
                strikes: None,
                scope: Default::default(),
                on_store_error: None,
                budget: None,
                guards: Vec::new(),
            });
        }
    });
    let started = std::time::Instant::now();
    let found = problems(&policy);
    assert!(started.elapsed() < std::time::Duration::from_secs(20));
    assert!(found.contains(&"flows: at most 16 flows, found 40".to_string()));
    assert!(found.contains(&"flow \"F0\": at most 32 steps in a flow, found 40".to_string()));
    // Per step: its id, its route, the lines, each line and its 8 names,
    // the statuses and the 8 of them, and the position.
    let per_step = 1 + 1 + 1 + 4 * (1 + 8) + 1 + 8 + 1;
    let most = 1 + Limits::MAX_FLOWS * (4 + Limits::MAX_STEPS * per_step);
    assert!(found.len() <= most, "{} problems", found.len());
    // Nothing beyond a bound is looked at.
    assert!(
        found
            .iter()
            .all(|problem| !problem.starts_with("flow \"F16\""))
    );
    assert!(
        found
            .iter()
            .all(|problem| !problem.contains("step \"S32\""))
    );
    assert!(found.iter().all(|problem| !problem.contains("nobody-8\"")));
}

// The third stage: the scope, the budget, the tries and the
// guards.

use arkgate_config::model::{FlowGuard, FlowScope, FlowStoreError};

fn guard(prefix: &str) -> FlowGuard {
    FlowGuard {
        path_prefix: prefix.into(),
        host: None,
        open: Vec::new(),
    }
}

#[test]
fn the_third_stage_compiles_and_only_the_tries_are_in_the_shape() {
    let plain = accepts(|_| {}).shape;
    let compiled = accepts(|p| {
        let flow = flow(p);
        flow.scope = FlowScope::Global;
        flow.on_store_error = Some(FlowStoreError::Refuse);
        flow.budget = Some(60);
        flow.guards = vec![FlowGuard {
            path_prefix: "/v1/".into(),
            host: Some("Shop.Example.COM.".into()),
            open: names(&["spare"]),
        }];
    });
    assert!(compiled.global && compiled.store_refuses);
    assert_eq!(compiled.budget, Some(60));
    let [found] = compiled.guards.as_slice() else {
        panic!("{:?}", compiled.guards);
    };
    assert_eq!(found.prefix, "/v1/");
    // As the host of a route: lower case, no dot at the end.
    assert_eq!(found.host.as_deref(), Some("shop.example.com"));
    assert_eq!(found.open, ["spare"]);
    // A journey that a client holds goes on after any of these changes.
    assert_eq!(compiled.shape, plain);

    let tried = accepts(|p| step(p, "confirm").tries = Some(5));
    assert_eq!(tried.steps[2].tries, Some(5));
    assert_eq!(tried.tries_of(2), Some((0, 5)));
    assert_ne!(tried.shape, plain);
    let other = accepts(|p| step(p, "confirm").tries = Some(6));
    assert_ne!(other.shape, tried.shape);
    let moved = accepts(|p| step(p, "submit").tries = Some(5));
    assert_ne!(moved.shape, tried.shape);
}

#[test]
fn a_flow_is_local_unless_it_says_global() {
    let plain = accepts(|_| {});
    assert!(!plain.global && !plain.store_refuses);
    assert!(plain.budget.is_none() && plain.guards.is_empty());
    assert!(plain.steps.iter().all(|step| step.tries.is_none()));
    let global = accepts(|p| flow(p).scope = FlowScope::Global);
    assert!(global.global && !global.store_refuses);
    let local = accepts(|p| {
        flow(p).scope = FlowScope::Global;
        flow(p).on_store_error = Some(FlowStoreError::Local);
    });
    assert!(local.global && !local.store_refuses);
    // The compiled form of a flow without the nodes has no field of them.
    let text = serde_json::to_string(&plain).unwrap();
    for field in ["global", "store_refuses", "budget", "guards", "tries"] {
        assert!(!text.contains(field), "{field} in {text}");
    }
}

#[test]
fn on_store_error_needs_the_scope_global() {
    let message = "`on-store-error` needs `scope \"global\"`: a local flow asks no store";
    for policy in [FlowStoreError::Refuse, FlowStoreError::Local] {
        refuses_only(|p| flow(p).on_store_error = Some(policy), FLOW, message);
    }
}

#[test]
fn a_budget_is_1_to_65535_and_tries_are_1_to_255() {
    refuses_only(
        |p| flow(p).budget = Some(0),
        FLOW,
        "`budget` 0 is outside 1 to 65535",
    );
    for budget in [1, u16::MAX] {
        assert_eq!(
            accepts(|p| flow(p).budget = Some(budget)).budget,
            Some(budget)
        );
    }
    refuses_only(
        |p| step(p, "submit").tries = Some(0),
        SUBMIT,
        "`tries` 0 is outside 1 to 255",
    );
    for tries in [1, u8::MAX] {
        let compiled = accepts(|p| step(p, "submit").tries = Some(tries));
        assert_eq!(compiled.steps[3].tries, Some(tries));
    }
}

#[test]
fn an_entry_step_has_no_tries() {
    refuses_only(
        |p| step(p, "start").tries = Some(3),
        "flow \"checkout\" step \"start\"",
        "`tries` is not allowed on an entry step: an entry step always passes",
    );
}

#[test]
fn at_most_4_steps_of_a_flow_have_tries() {
    let counted = |steps: usize| {
        move |p: &mut Policy| {
            add_flow(p, "more", 6);
            for step in p.flows[1].steps.iter_mut().skip(1).take(steps) {
                step.after = vec![names(&["s0"])];
                step.tries = Some(2);
            }
        }
    };
    let compiled = compile(&with(counted(4)), &fixtures()).unwrap();
    let places: Vec<_> = (0..6).map(|at| compiled.flows[1].tries_of(at)).collect();
    assert_eq!(
        places,
        [
            None,
            Some((0, 2)),
            Some((1, 2)),
            Some((2, 2)),
            Some((3, 2)),
            None
        ]
    );
    refuses_only(
        counted(5),
        "flow \"more\"",
        "at most 4 steps of a flow have `tries`, found 5",
    );
}

#[test]
fn a_guard_has_a_path_that_starts_with_a_slash() {
    let message = "`path-prefix` starts with `/` and has at most 256 bytes";
    for prefix in ["", "v1/", "*", "/v1/\n", "/v1/\u{7f}"] {
        let at = format!("flow \"checkout\" guard {prefix:?}");
        let found = problems(&with(|p| flow(p).guards = vec![guard(prefix)]));
        assert_eq!(found.len(), 1, "{prefix:?}: {found:#?}");
        assert!(found[0].ends_with(message), "{prefix:?}: {found:#?}");
        // The place names the prefix, escaped.
        assert!(
            found[0].starts_with("flow \"checkout\" guard "),
            "{at}: {found:#?}"
        );
    }
    let longest = format!("/{}", "a".repeat(255));
    assert_eq!(longest.len(), 256);
    let compiled = accepts(|p| flow(p).guards = vec![guard(&longest)]);
    assert_eq!(compiled.guards[0].prefix, longest);
    let longer = format!("/{}", "a".repeat(256));
    let found = problems(&with(|p| flow(p).guards = vec![guard(&longer)]));
    assert_eq!(found.len(), 1, "{found:#?}");
    assert!(found[0].ends_with(message), "{found:#?}");
}

#[test]
fn the_host_of_a_guard_is_a_host() {
    for host in [
        "",
        "a/b",
        "a b",
        "user@shop.example.com",
        "shop\n.example.com",
    ] {
        let found = problems(&with(|p| {
            let mut one = guard("/v1/");
            one.host = Some(host.into());
            flow(p).guards = vec![one];
        }));
        assert_eq!(found.len(), 1, "{host:?}: {found:#?}");
        assert!(found[0].contains("invalid host"), "{host:?}: {found:#?}");
    }
    let long = "a".repeat(254);
    let found = problems(&with(|p| {
        let mut one = guard("/v1/");
        one.host = Some(long.clone());
        flow(p).guards = vec![one];
    }));
    assert_eq!(found.len(), 1, "{found:#?}");
}

#[test]
fn at_most_4_guards_with_8_open_routes() {
    let compiled =
        accepts(|p| flow(p).guards = (0..4).map(|at| guard(&format!("/g{at}/"))).collect());
    assert_eq!(compiled.guards.len(), 4);
    refuses_only(
        |p| flow(p).guards = (0..5).map(|at| guard(&format!("/g{at}/"))).collect(),
        FLOW,
        "at most 4 `guard` nodes, found 5",
    );
    let open = |count: usize| {
        move |p: &mut Policy| {
            let mut one = guard("/v1/");
            for at in 0..count {
                let id = format!("open-{at}");
                p.routes.push(route(&id));
                one.open.push(id);
            }
            flow(p).guards = vec![one];
        }
    };
    assert_eq!(accepts(open(8)).guards[0].open.len(), 8);
    refuses_only(
        open(9),
        "flow \"checkout\" guard \"/v1/\"",
        "at most 8 routes in `open`, found 9",
    );
}

#[test]
fn open_names_routes_of_the_policy_once() {
    let at = "flow \"checkout\" guard \"/v1/\"";
    let with_open = |open: &'static [&'static str]| {
        move |p: &mut Policy| {
            let mut one = guard("/v1/");
            one.open = names(open);
            flow(p).guards = vec![one];
        }
    };
    refuses_only(
        with_open(&["nowhere"]),
        at,
        "`open` names the route \"nowhere\", which the policy does not have",
    );
    refuses_only(
        with_open(&["spare", "spare"]),
        at,
        "`open` names the route \"spare\" more than once",
    );
    // A step is never outside, so naming its route is only a warning.
    let policy = with(with_open(&["cart"]));
    let (compiled, warnings) = compile_with_warnings(&policy, &fixtures()).unwrap();
    assert_eq!(compiled.flows[0].guards[0].open, ["cart"]);
    assert_eq!(warnings.len(), 1, "{warnings:#?}");
    assert_eq!(warnings[0].location, at);
    assert_eq!(
        warnings[0].message,
        "the route \"cart\" is a step of this flow and needs no `open`"
    );
}

#[test]
fn every_format_reads_the_third_stage_alike() {
    let policy = with(|p| {
        let flow = flow(p);
        flow.scope = FlowScope::Global;
        flow.on_store_error = Some(FlowStoreError::Refuse);
        flow.budget = Some(60);
        let mut one = guard("/v1/");
        one.host = Some("shop.example.com".into());
        one.open = names(&["spare"]);
        flow.guards = vec![one, guard("/v2")];
        step(p, "confirm").tries = Some(5);
    });
    let hash = policy_hash(&compile(&policy, &fixtures()).unwrap()).unwrap();
    for format in [Format::Kdl, Format::Json, Format::Toml] {
        let text = formats::serialize(format, &policy).unwrap();
        let read = formats::parse(format, &text).unwrap();
        assert_eq!(read, policy, "{format:?}:\n{text}");
        let again = policy_hash(&compile(&read, &fixtures()).unwrap()).unwrap();
        assert_eq!(again, hash, "{format:?}");
    }
    // The lines of the third stage, as the proxy writes a policy.
    let kdl = formats::serialize(Format::Kdl, &policy).unwrap();
    for line in [
        "    scope global\n",
        "    on-store-error refuse\n",
        "    budget 60\n",
        "    guard path-prefix=\"/v1/\" host=shop.example.com {\n        open spare\n    }\n",
        "    guard path-prefix=\"/v2\"\n",
        "        tries 5\n",
    ] {
        assert!(kdl.contains(line), "{line} in:\n{kdl}");
    }
}

/// The policy of a guard: the steps of a checkout under `/shop/`, a page of
/// help that stays open, a step of another flow under the same path, and a
/// route that takes the rest of every host.
const GUARDED: &str = r#"schema-version 1
route "start" {
    match host="shop.example.com" method="POST" path="/shop/start"
    upstream "app"
    on-engine-error "fail-closed"
}
route "pay" {
    match host="shop.example.com" method="POST" path="/shop/pay"
    upstream "app"
    on-engine-error "fail-closed"
}
route "help" {
    match host="shop.example.com" method="GET" path="/shop/help"
    upstream "app"
    on-engine-error "fail-closed"
}
route "gift" {
    match host="shop.example.com" method="POST" path="/shop/gift"
    upstream "app"
    on-engine-error "fail-closed"
}
route "rest" {
    match path-prefix="/"
    upstream "app"
    on-engine-error "fail-closed"
}
flow "checkout" {
    mode "enforce"
    expires "15m"
    guard path-prefix="/shop/" host="shop.example.com" {
        open "help"
    }
    step "start" route="start"
    step "pay" route="pay" { after "start" }
}
flow "gift" {
    mode "enforce"
    expires "15m"
    step "gift" route="gift"
}
"#;

#[test]
fn a_guard_takes_what_is_under_its_path_and_no_step() {
    let policy = formats::parse(Format::Kdl, GUARDED).unwrap();
    let compiled = compile(&policy, &fixtures()).unwrap();
    let engine = arkgate_engine::Engine::new(compiled).unwrap();
    let shop = "shop.example.com";
    let outside = |method: &str, host: &str, path: &str| {
        let route = engine.route(method, host, path);
        let found = engine.outside(route, host, path);
        (route.map(|route| route.id.as_str()), found)
    };
    // A step, the open route and a step of another flow are not outside.
    assert_eq!(outside("POST", shop, "/shop/start"), (Some("start"), None));
    assert_eq!(outside("POST", shop, "/shop/pay"), (Some("pay"), None));
    assert_eq!(outside("GET", shop, "/shop/help"), (Some("help"), None));
    assert_eq!(outside("POST", shop, "/shop/gift"), (Some("gift"), None));
    // Another method on the path of a step, of the open route and of the
    // other flow goes to the route for the rest, and is outside.
    for (method, path) in [
        ("GET", "/shop/pay"),
        ("PUT", "/shop/start"),
        ("DELETE", "/shop/pay"),
        ("POST", "/shop/help"),
        ("GET", "/shop/gift"),
    ] {
        assert_eq!(
            outside(method, shop, path),
            (Some("rest"), Some(0)),
            "{method} {path}"
        );
    }
    // A path beside the steps, the place of the prefix itself, and other
    // spellings that an upstream may read as a place under it.
    for path in [
        "/shop/admin",
        "/shop/pay/again",
        "/shop/",
        "/shop",
        "/SHOP/admin",
        "/shop/admin;v=1",
        "/shop;v=1/admin",
        "/Shop;x",
    ] {
        assert_eq!(
            outside("GET", shop, path),
            (Some("rest"), Some(0)),
            "{path}"
        );
    }
    // The host as a route reads it.
    for host in ["SHOP.example.com", "shop.example.com."] {
        assert_eq!(outside("GET", host, "/shop/admin").1, Some(0), "{host}");
    }
    // What is not under the path, or on another host, is not the guard's.
    for (host, path) in [
        (shop, "/"),
        (shop, "/shopping"),
        (shop, "/other/shop/pay"),
        ("other.example.com", "/shop/admin"),
        ("", "/shop/admin"),
    ] {
        assert_eq!(
            outside("GET", host, path),
            (Some("rest"), None),
            "{host} {path}"
        );
    }
    // A request that matches no route is outside as well.
    assert_eq!(engine.outside(None, shop, "/shop/nowhere"), Some(0));
    assert_eq!(engine.outside(None, shop, "/elsewhere"), None);
}

#[test]
fn a_guard_that_refuses_goes_before_one_that_records() {
    // Two flows guard the same path. The one in `shadow` stands first and
    // leaves open what the other one closes.
    let watch = r#"flow "watch" {
    mode "shadow"
    expires "15m"
    guard path-prefix="/shop/" {
        open "help"
    }
    step "watched" route="rest-watched"
}
"#;
    let route = r#"route "rest-watched" {
    match method="POST" path="/watched"
    upstream "app"
    on-engine-error "fail-closed"
}
"#;
    let at = GUARDED.find("flow \"checkout\"").unwrap();
    let both = format!("{}{route}{watch}{}", &GUARDED[..at], &GUARDED[at..]);
    let text = both.replace(
        "        open \"help\"\n    }\n    step \"start\"",
        "    }\n    step \"start\"",
    );
    let policy = formats::parse(Format::Kdl, &text).unwrap();
    let compiled = compile(&policy, &fixtures()).unwrap();
    let names: Vec<_> = compiled.flows.iter().map(|flow| flow.id.as_str()).collect();
    assert_eq!(names, ["watch", "checkout", "gift"]);
    let engine = arkgate_engine::Engine::new(compiled).unwrap();
    let shop = "shop.example.com";
    let outside = |method: &str, host: &str, path: &str| {
        engine.outside(engine.route(method, host, path), host, path)
    };
    // Outside both: the flow that refuses decides.
    assert_eq!(outside("GET", shop, "/shop/admin"), Some(1));
    // Open in the first, closed in the second: closed.
    assert_eq!(outside("GET", shop, "/shop/help"), Some(1));
    // On a host that only the guard without a host takes, it records.
    // The route `help` is one of the shop only, so on another host that
    // path is not the open route either.
    for path in ["/shop/admin", "/shop/help"] {
        assert_eq!(outside("GET", "other.example.com", path), Some(0), "{path}");
    }
    assert_eq!(outside("POST", shop, "/shop/pay"), None);
}

#[test]
fn a_policy_without_a_guard_has_nothing_outside() {
    let compiled = compile(&base(), &fixtures()).unwrap();
    let engine = arkgate_engine::Engine::new(compiled).unwrap();
    for path in ["/v1/cart", "/v1/nowhere", "/"] {
        let route = engine.route("GET", "", path);
        assert_eq!(engine.outside(route, "", path), None, "{path}");
    }
}
