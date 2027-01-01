//! Prompts: the `prompts` node of the `behavior` block and the
//! `prompt` and `answer` nodes of the routes.

use arkgate_config::model as m;
use arkgate_engine::given::{Step, steps};
use arkgate_engine::prompts::{self as ir, Prompts as Limits};

use super::{Compiler, parse_duration_ms};

impl Compiler<'_> {
    /// A duration of the node in ticks of 100 ms within its bounds, or an
    /// error and the default.
    fn prompts_ticks(
        &mut self,
        found: Option<&str>,
        (low, high, default): (u32, u32, u32),
        (at, bounds): (&str, &str),
    ) -> u32 {
        match found.map(parse_duration_ms) {
            None => default,
            Some(Ok(ms)) => match u32::try_from(ms / 100) {
                Ok(ticks) if ms % 100 == 0 && (low..=high).contains(&ticks) => ticks,
                _ => {
                    self.error(at, bounds);
                    default
                }
            },
            Some(Err(message)) => {
                self.error(at, message);
                default
            }
        }
    }

    /// A budget of the node in bytes, or an error and none.
    fn prompts_budget(&mut self, found: Option<u32>, at: &str) -> u32 {
        match found {
            None => 0,
            Some(bytes) if (Limits::MIN_BUDGET..=Limits::MAX_BUDGET).contains(&bytes) => bytes,
            Some(bytes) => {
                let message = format!(
                    "{bytes} is outside {} to {}: a budget is in bytes, from 1 KiB to 1 GiB",
                    Limits::MIN_BUDGET,
                    Limits::MAX_BUDGET
                );
                self.error(at, message);
                0
            }
        }
    }

    fn prompts_node(&mut self, node: &m::BehaviorPrompts) -> ir::Prompts {
        let at = "behavior.prompts";
        let keep = (
            Limits::MIN_KEEP_TICKS,
            Limits::MAX_KEEP_TICKS,
            Limits::DEFAULT_KEEP_TICKS,
        );
        let place = (&*format!("{at}.keep"), "`keep` is from 1m to 24h");
        let keep_ticks = self.prompts_ticks(node.keep.as_deref(), keep, place);
        let window = (
            Limits::MIN_WINDOW_TICKS,
            Limits::MAX_WINDOW_TICKS,
            Limits::DEFAULT_WINDOW_TICKS,
        );
        let place = (&*format!("{at}.window"), "`window` is from 10s to 24h");
        let window_ticks = self.prompts_ticks(node.window.as_deref(), window, place);
        if window_ticks > keep_ticks {
            let message = "`window` is at most `keep`: a client that is forgotten within the window has its budget back";
            self.error(&format!("{at}.window"), message);
        }
        let tries = match node.tries {
            None => Limits::DEFAULT_TRIES,
            Some(tries) if (Limits::MIN_TRIES..=Limits::MAX_TRIES).contains(&tries) => tries,
            Some(tries) => {
                let message = format!(
                    "{tries} is outside {} to {}",
                    Limits::MIN_TRIES,
                    Limits::MAX_TRIES
                );
                self.error(&format!("{at}.tries"), message);
                Limits::DEFAULT_TRIES
            }
        };
        let asked = self.prompts_budget(node.asked, &format!("{at}.asked"));
        let answered = self.prompts_budget(node.answered, &format!("{at}.answered"));
        if node.over.is_some() && node.asked.is_none() && node.answered.is_none() {
            let message = "`over` says what a client over a budget gets, and the node has neither `asked` nor `answered`";
            self.error(&format!("{at}.over"), message);
        }
        if node.leak.is_some() && node.marks.is_empty() {
            let message =
                "`leak` says what happens to an answer with a mark, and the node has no `marks`";
            self.error(&format!("{at}.leak"), message);
        }
        let holder = node.holder.as_ref();
        let holder = holder.and_then(|h| self.holder(h, &format!("{at}.holder")));
        if node.marks.len() > Limits::MAX_MARKS {
            let message = format!(
                "at most {} marks are allowed, found {}",
                Limits::MAX_MARKS,
                node.marks.len()
            );
            self.error(&format!("{at}.marks"), message);
        }
        let mut marks: Vec<String> = Vec::new();
        for (place, text) in node.marks.iter().enumerate() {
            let at = format!("{at}.marks[{place}]");
            let lower = text.to_ascii_lowercase();
            if !ir::mark(text) {
                let message = "a mark is 16 to 128 characters of A-Z, a-z, 0-9, `.`, `_`, `~` and `-`, with at least six different ones: a text that an answer carries as it is, and that nothing else is likely to";
                self.error(&at, message);
            } else if marks.iter().any(|m| m.to_ascii_lowercase() == lower) {
                let message =
                    "the mark is there twice: a capital and a small letter are the same letter";
                self.error(&at, message);
            } else {
                marks.push(text.clone());
            }
        }
        marks.sort_unstable();
        ir::Prompts {
            keep_ticks,
            // Within what the type holds: the bounds are.
            tries: u16::try_from(tries).unwrap_or(Limits::DEFAULT_TRIES as u16),
            window_ticks,
            asked,
            answered,
            refuse: node.over == Some(m::PromptsOver::Refuse),
            cut: node.leak == Some(m::PromptsLeak::Cut),
            holder,
            marks,
            routes: Vec::new(),
        }
    }

    /// The pointers of one kind of node of a route, as steps.
    fn prompts_places(&mut self, places: &[m::BehaviorText], at: &str) -> Vec<Vec<Step>> {
        if places.len() > Limits::MAX_PLACES {
            let message = format!("at most {} are allowed", Limits::MAX_PLACES);
            self.error(at, message);
        }
        let mut paths = Vec::new();
        for (place, text) in places.iter().enumerate() {
            let at = format!("{at}[{place}]");
            if places[..place].contains(text) {
                self.error(&at, "the same place is named twice");
                continue;
            }
            match steps(&text.json) {
                Ok(path) => paths.push(path),
                Err(message) => self.error(&at, message),
            }
        }
        paths.truncate(Limits::MAX_PLACES);
        paths
    }

    pub(super) fn prompts(&mut self, policy: &m::Policy) -> Option<ir::Prompts> {
        let node = policy.behavior.as_ref().and_then(|b| b.prompts.as_ref());
        let mut prompts = node.map(|node| self.prompts_node(node));
        let mut routes = Vec::new();
        for (index, route) in policy.routes.iter().enumerate() {
            let Some(behavior) = route.behavior.as_ref() else {
                continue;
            };
            if behavior.prompt.is_empty() && behavior.answer.is_empty() {
                continue;
            }
            let at = format!("routes[{}].behavior", route.id);
            if node.is_none() {
                let message =
                    "the `behavior` block has no `prompts` node, so nothing reads a prompt";
                self.error(&at, message);
            }
            if behavior.prompt.is_empty() {
                let message = "a route says where its answers carry text only when it says where its requests carry a prompt: add a `prompt` node";
                self.error(&format!("{at}.answer"), message);
            }
            if !behavior.prompt.is_empty() && route.body.is_none() {
                let message = "the route has no `body` section to read the prompt from";
                self.error(&format!("{at}.prompt"), message);
            }
            // An answer is counted and searched when it comes from the
            // application for the client that asked.
            let not_taken = [
                (
                    route.cache_response.is_some(),
                    "cache-response",
                    "an answer from the cache is no answer of a model to this client",
                ),
                (
                    route.aggregate_response.is_some(),
                    "aggregate-response",
                    "the proxy makes the answer of an aggregate itself",
                ),
                (
                    route.grpc.is_some(),
                    "grpc",
                    "the body of a call is no JSON document",
                ),
                (
                    route.ws_message.is_some(),
                    "ws-message",
                    "a WebSocket has no body to read",
                ),
            ];
            for (on, what, why) in not_taken {
                if on {
                    let message = format!("a route with `{what}` takes no prompt: {why}");
                    self.error(&at, message);
                }
            }
            let prompt = self.prompts_places(&behavior.prompt, &format!("{at}.prompt"));
            let answer = self.prompts_places(&behavior.answer, &format!("{at}.answer"));
            if !behavior.answer.is_empty() && node.is_some_and(|node| node.marks.is_empty()) {
                let message = "the `prompts` node has no `marks`, so nothing is looked for in the answers of the route";
                self.warning(&format!("{at}.answer"), message);
            }
            // The marks are looked for in the bytes of an answer as they
            // come. That finds one in a document, and misses one that
            // an answer in pieces has in two of them.
            let marked = node.is_some_and(|node| !node.marks.is_empty());
            if marked && !behavior.prompt.is_empty() && behavior.answer.is_empty() {
                let message = "the route has no `answer` node: an answer that comes in pieces, as a stream of events or of lines, is searched as it comes, and a mark that two pieces share is not found. Add `answer` with the place of the text in a piece. It changes nothing for an answer that is one document";
                self.warning(&format!("{at}.answer"), message);
            }
            let Ok(route) = u16::try_from(index) else {
                continue;
            };
            if !prompt.is_empty() {
                routes.push(ir::PromptRoute {
                    route,
                    prompt,
                    answer,
                });
            }
        }
        if node.is_some() && routes.is_empty() {
            let message = "no route has a `prompt` node, so nothing is read";
            self.warning("behavior.prompts", message);
        }
        if routes.len() > Limits::MAX_ROUTES {
            let message = format!(
                "at most {} routes take a prompt, found {}",
                Limits::MAX_ROUTES,
                routes.len()
            );
            self.error("behavior.prompts", message);
            routes.truncate(Limits::MAX_ROUTES);
        }
        let mut prompts = prompts.take()?;
        prompts.routes = routes;
        Some(prompts)
    }
}
