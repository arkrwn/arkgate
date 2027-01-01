//! Where a route sits in the flows of one policy.

use std::collections::BTreeMap;

use arkgate_engine::CompiledPolicy;

/// A step of a flow: an index into `CompiledPolicy::flows` and an index into
/// the steps of that flow.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Place {
    pub flow: u16,
    pub step: u8,
}

/// The place of every route of one policy. Built once per snapshot, read
/// for every request.
#[derive(Clone, Debug)]
pub struct Program {
    /// By the index of the route in `CompiledPolicy::routes`. Empty when the
    /// policy has no flow.
    places: Vec<Option<Place>>,
    enrolled: bool,
}

impl Program {
    /// The compiler makes sure that a route is a step of at most one flow,
    /// that a policy has at most 16 flows and a flow at most 32 steps. This
    /// does not repeat those checks and does not rely on them:
    ///
    /// - a route that two steps name gets the place of the first, in the
    ///   order of the policy,
    /// - a step at index 32 or above is placed, and [`crate::check`]
    ///   refuses every request on it,
    /// - a flow at index 65,536 or above cannot be named by a [`Place`] and
    ///   its routes get none.
    ///
    /// A policy without a flow allocates nothing.
    #[must_use]
    pub fn new(policy: &CompiledPolicy) -> Self {
        if policy.flows.is_empty() {
            return Self {
                places: Vec::new(),
                enrolled: false,
            };
        }
        // A map in order and not a hash map: a hash map draws a random
        // seed from the system, and this crate has no randomness.
        let mut by_route: BTreeMap<&str, Place> = BTreeMap::new();
        for (flow, compiled) in policy.flows.iter().enumerate() {
            let Ok(flow) = u16::try_from(flow) else {
                break;
            };
            for (step, compiled) in compiled.steps.iter().enumerate() {
                // An index that does not fit 8 bits becomes 255. `check`
                // refuses every step at 32 or above, whatever the flow
                // has there, so a request on such a route is refused.
                let step = u8::try_from(step).unwrap_or(u8::MAX);
                by_route
                    .entry(compiled.route.as_str())
                    .or_insert(Place { flow, step });
            }
        }
        let places: Vec<Option<Place>> = policy
            .routes
            .iter()
            .map(|route| by_route.get(route.id.as_str()).copied())
            .collect();
        let enrolled = places.iter().any(Option::is_some);
        Self { places, enrolled }
    }

    /// No route of the policy is a step, so no request needs a look.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        !self.enrolled
    }

    /// The step that the route at this index of `CompiledPolicy::routes`
    /// is. `None` for a route outside every flow and for an index that the
    /// policy does not have.
    #[must_use]
    pub fn place(&self, route: usize) -> Option<Place> {
        self.places.get(route).copied().flatten()
    }
}

#[cfg(test)]
mod tests {
    use arkgate_engine::Mode;
    use arkgate_engine::ir::{
        FailPolicy, Flow, FlowBind, FlowCarrier, FlowStep, PathMatch, Route, RouteMatch,
    };

    use super::*;
    use crate::{Cause, Journey, State, Verdict, check};

    fn route(id: &str) -> Route {
        Route {
            id: id.into(),
            matcher: RouteMatch {
                host: None,
                methods: Vec::new(),
                path: PathMatch::Any,
            },
            upstream: "upstream".into(),
            on_engine_error: FailPolicy::FailClosed,
            cors: None,
            body: None,
            rules: Vec::new(),
            rate_limits: Vec::new(),
            crs: None,
            rewrite: None,
            transform: None,
            cache: None,
            compress: None,
            aggregate: None,
            behavior: None,
            ws: None,
            grpc: None,
        }
    }

    fn flow(id: &str, routes: &[&str]) -> Flow {
        Flow {
            id: id.into(),
            mode: Mode::Enforce,
            bind: FlowBind::Ticket,
            carrier: FlowCarrier::Cookie,
            expires_s: 900,
            status: 403,
            shape: 0,
            steps: routes
                .iter()
                .enumerate()
                .map(|(at, route)| FlowStep {
                    id: format!("s{at}"),
                    route: (*route).into(),
                    after: Vec::new(),
                    once: false,
                    end: false,
                    success: Vec::new(),
                    gap_min_s: None,
                    gap_max_s: None,
                    values: Vec::new(),
                    tries: None,
                })
                .collect(),
            pin: Vec::new(),
            strikes: None,
            decoy: None,
            values: Vec::new(),
            global: false,
            store_refuses: false,
            budget: None,
            guards: Vec::new(),
        }
    }

    fn policy(routes: &[&str], flows: Vec<Flow>) -> CompiledPolicy {
        CompiledPolicy {
            schema_version: 1,
            trust: Vec::new(),
            routes: routes.iter().map(|id| route(id)).collect(),
            rules: Vec::new(),
            exceptions: Vec::new(),
            crs: None,
            behavior: None,
            scoring: None,
            flows,
            ..CompiledPolicy::default()
        }
    }

    fn place(flow: u16, step: u8) -> Option<Place> {
        Some(Place { flow, step })
    }

    #[test]
    fn a_policy_without_a_flow_has_no_place() {
        let program = Program::new(&policy(&["a", "b"], Vec::new()));
        assert!(program.is_empty());
        for route in [0, 1, 2, usize::MAX] {
            assert_eq!(program.place(route), None);
        }
        let nothing = Program::new(&policy(&[], Vec::new()));
        assert!(nothing.is_empty());
        assert_eq!(nothing.place(0), None);
    }

    #[test]
    fn a_route_has_the_place_of_its_step() {
        let routes = ["home", "pay-start", "search", "login", "pay-submit"];
        let flows = vec![
            flow("pay", &["pay-start", "pay-submit"]),
            flow("auth", &["login"]),
        ];
        let program = Program::new(&policy(&routes, flows));
        assert!(!program.is_empty());
        let places: Vec<Option<Place>> = (0..routes.len())
            .map(|route| program.place(route))
            .collect();
        assert_eq!(places, [None, place(0, 0), None, place(1, 0), place(0, 1)]);
        // An index that the policy does not have.
        for route in [routes.len(), routes.len() + 1, usize::MAX] {
            assert_eq!(program.place(route), None);
        }
    }

    #[test]
    fn a_flow_of_routes_that_the_policy_does_not_have_places_nothing() {
        let program = Program::new(&policy(&["a", "b"], vec![flow("f", &["x", "y"])]));
        assert!(program.is_empty());
        assert_eq!((program.place(0), program.place(1)), (None, None));
        let no_route = Program::new(&policy(&[], vec![flow("f", &["x"])]));
        assert!(no_route.is_empty());
        let no_step = Program::new(&policy(&["a"], vec![flow("f", &[])]));
        assert!(no_step.is_empty());
    }

    #[test]
    fn the_first_step_that_names_a_route_wins() {
        // The compiler refuses both of these policies.
        let flows = vec![flow("one", &["a", "b", "a"]), flow("two", &["b", "c"])];
        let program = Program::new(&policy(&["a", "b", "c"], flows));
        let places = [program.place(0), program.place(1), program.place(2)];
        assert_eq!(places, [place(0, 0), place(0, 1), place(1, 1)]);

        // Two routes with one id are both the step.
        let program = Program::new(&policy(&["a", "a"], vec![flow("f", &["a"])]));
        assert_eq!(
            (program.place(0), program.place(1)),
            (place(0, 0), place(0, 0))
        );
    }

    #[test]
    fn every_flow_of_the_largest_policy_has_its_index() {
        let names: Vec<String> = (0..Flow::MAX_FLOWS * Flow::MAX_STEPS)
            .map(|at| format!("r{at}"))
            .collect();
        let routes: Vec<&str> = names.iter().map(String::as_str).collect();
        let flows: Vec<Flow> = routes
            .chunks(Flow::MAX_STEPS)
            .enumerate()
            .map(|(at, steps)| flow(&format!("f{at}"), steps))
            .collect();
        assert_eq!(flows.len(), Flow::MAX_FLOWS);
        let program = Program::new(&policy(&routes, flows));
        for route in 0..routes.len() {
            let expected = place(
                u16::try_from(route / Flow::MAX_STEPS).unwrap(),
                u8::try_from(route % Flow::MAX_STEPS).unwrap(),
            );
            assert_eq!(program.place(route), expected, "route {route}");
        }
    }

    #[test]
    fn a_step_past_the_limit_is_placed_where_every_request_is_refused() {
        let names: Vec<String> = (0..300).map(|at| format!("r{at}")).collect();
        let routes: Vec<&str> = names.iter().map(String::as_str).collect();
        let flows = vec![flow("long", &routes)];
        let policy = policy(&routes, flows);
        let program = Program::new(&policy);
        let live = Journey::Live(State {
            done: u32::MAX,
            ended: false,
            ..State::default()
        });
        for route in 0..routes.len() {
            let step = u8::try_from(route).unwrap_or(u8::MAX);
            assert_eq!(program.place(route), place(0, step), "route {route}");
            let verdict = check(&policy.flows[0], step, &live, 0, &[crate::Carried::None; 2]);
            if route < Flow::MAX_STEPS {
                assert_eq!(verdict, Verdict::Pass, "route {route}");
            } else {
                assert_eq!(verdict, Verdict::Reject(Cause::NoJourney), "route {route}");
            }
        }
    }
}
