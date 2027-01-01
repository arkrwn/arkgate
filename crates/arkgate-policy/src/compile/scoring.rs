//! The `scoring` block of a policy.

use arkgate_config::model as m;
use arkgate_config::scoring as s;
use arkgate_engine::decision::Mode;
use arkgate_engine::scoring::{self as ir, Scoring as Limits, ScoringInputId};

use super::{Compiler, parse_duration_ms};

const fn input_id(id: s::ScoringInputId) -> ScoringInputId {
    match id {
        s::ScoringInputId::RuleBlock => ScoringInputId::RuleBlock,
        s::ScoringInputId::CrsBlock => ScoringInputId::CrsBlock,
        s::ScoringInputId::RateLimited => ScoringInputId::RateLimited,
        s::ScoringInputId::FlowRefused => ScoringInputId::FlowRefused,
        s::ScoringInputId::Honeypot => ScoringInputId::Honeypot,
        s::ScoringInputId::StrictHttp => ScoringInputId::StrictHttp,
        s::ScoringInputId::AuthFailureBurst => ScoringInputId::AuthFailureBurst,
        s::ScoringInputId::CredentialStuffing => ScoringInputId::CredentialStuffing,
        s::ScoringInputId::Enumeration => ScoringInputId::Enumeration,
        s::ScoringInputId::SequentialId => ScoringInputId::SequentialId,
        s::ScoringInputId::ObjectProbing => ScoringInputId::ObjectProbing,
        s::ScoringInputId::ObjectSpread => ScoringInputId::ObjectSpread,
        s::ScoringInputId::FlowForged => ScoringInputId::FlowForged,
        s::ScoringInputId::FlowSkipped => ScoringInputId::FlowSkipped,
        s::ScoringInputId::FlowReplayed => ScoringInputId::FlowReplayed,
        s::ScoringInputId::FlowRushed => ScoringInputId::FlowRushed,
        s::ScoringInputId::FlowTampered => ScoringInputId::FlowTampered,
        s::ScoringInputId::FlowOutside => ScoringInputId::FlowOutside,
        s::ScoringInputId::IdentityChange => ScoringInputId::IdentityChange,
        s::ScoringInputId::UnusualOrder => ScoringInputId::UnusualOrder,
        s::ScoringInputId::Trap => ScoringInputId::Trap,
        s::ScoringInputId::Canary => ScoringInputId::Canary,
        s::ScoringInputId::Lure => ScoringInputId::Lure,
        s::ScoringInputId::RouteSweep => ScoringInputId::RouteSweep,
        s::ScoringInputId::InputProbing => ScoringInputId::InputProbing,
        s::ScoringInputId::AccessProbing => ScoringInputId::AccessProbing,
        s::ScoringInputId::ParameterProbing => ScoringInputId::ParameterProbing,
        s::ScoringInputId::Campaign => ScoringInputId::Campaign,
        s::ScoringInputId::Persistence => ScoringInputId::Persistence,
        s::ScoringInputId::Rhythm => ScoringInputId::Rhythm,
        s::ScoringInputId::FalseAgent => ScoringInputId::FalseAgent,
        s::ScoringInputId::ObjectForeign => ScoringInputId::ObjectForeign,
        s::ScoringInputId::ObjectUngiven => ScoringInputId::ObjectUngiven,
        s::ScoringInputId::ShapeListed => ScoringInputId::ShapeListed,
        s::ScoringInputId::ShapeChanged => ScoringInputId::ShapeChanged,
        s::ScoringInputId::FalseBrowser => ScoringInputId::FalseBrowser,
        s::ScoringInputId::PromptInjected => ScoringInputId::PromptInjected,
        s::ScoringInputId::PromptVaried => ScoringInputId::PromptVaried,
        s::ScoringInputId::PromptOver => ScoringInputId::PromptOver,
        s::ScoringInputId::PromptLeaked => ScoringInputId::PromptLeaked,
    }
}

impl Compiler<'_> {
    /// A duration in whole ticks of 100 ms within `range`, or an error and
    /// the low end.
    fn scoring_ticks(&mut self, text: &str, range: (u32, u32), at: &str, bounds: &str) -> u32 {
        let ms = match parse_duration_ms(text) {
            Ok(ms) => ms,
            Err(message) => {
                self.error(at, message);
                return range.0;
            }
        };
        if ms % Limits::TICK_MS != 0 {
            self.error(at, format!("`{text}` is not a multiple of 100ms"));
        }
        match u32::try_from(ms / Limits::TICK_MS) {
            Ok(ticks) if (range.0..=range.1).contains(&ticks) => ticks,
            _ => {
                self.error(at, format!("`{text}` is outside {bounds}"));
                range.0
            }
        }
    }

    pub(super) fn scoring(&mut self, policy: &m::Policy) -> Option<ir::Scoring> {
        let block = policy.scoring.as_ref()?;
        let mode = match block.mode {
            Some(m::Mode::Enforce) => Mode::Enforce,
            _ => Mode::Shadow,
        };
        let half_life_ticks =
            block
                .half_life
                .as_ref()
                .map_or(Limits::DEFAULT_HALF_LIFE_TICKS, |text| {
                    let range = (Limits::MIN_HALF_LIFE_TICKS, Limits::MAX_HALF_LIFE_TICKS);
                    self.scoring_ticks(text, range, "scoring.half-life", "1m to 24h")
                });
        if block.inputs.is_empty() {
            let message = "name at least one input: a block without one scores nothing";
            self.error("scoring.inputs", message);
        }
        let mut inputs = Vec::new();
        for id in ScoringInputId::ALL {
            let mut named = block.inputs.iter().filter(|i| input_id(i.id) == id);
            let Some(input) = named.next() else {
                continue;
            };
            let at = format!("scoring.inputs[{}]", id.name());
            if named.next().is_some() {
                self.error(&at, "the input is named more than once");
            }
            if !(1..=Limits::MAX_WEIGHT).contains(&input.weight) {
                self.error(
                    &format!("{at}.weight"),
                    format!("{} is outside 1 to {}", input.weight, Limits::MAX_WEIGHT),
                );
            }
            if id == ScoringInputId::FalseAgent && policy.agents.is_none() {
                self.warning(
                    &at,
                    "the policy has no `agents` block, so this input never fires",
                );
            }
            let of_given = matches!(
                id,
                ScoringInputId::ObjectForeign | ScoringInputId::ObjectUngiven
            );
            let given = policy.behavior.as_ref().and_then(|b| b.given.as_ref());
            if of_given && given.is_none() {
                self.warning(
                    &at,
                    "the `behavior` block has no `given` node, so this input never fires",
                );
            }
            let shapes = policy.behavior.as_ref().and_then(|b| b.shapes.as_ref());
            let of_shapes = matches!(
                id,
                ScoringInputId::ShapeListed
                    | ScoringInputId::ShapeChanged
                    | ScoringInputId::FalseBrowser
            );
            match shapes {
                None if of_shapes => self.warning(
                    &at,
                    "the `behavior` block has no `shapes` node, so this input never fires",
                ),
                Some(shapes) if id == ScoringInputId::ShapeListed && shapes.listed.is_empty() => {
                    self.warning(
                        &at,
                        "the `shapes` node lists no shape, so this input never fires",
                    );
                }
                Some(shapes) if id == ScoringInputId::ShapeChanged && shapes.holder.is_none() => {
                    self.warning(
                        &at,
                        "the `shapes` node has no `holder`, so no session is followed and this input never fires",
                    );
                }
                _ => {}
            }
            let prompts = policy.behavior.as_ref().and_then(|b| b.prompts.as_ref());
            let of_prompts = matches!(
                id,
                ScoringInputId::PromptInjected
                    | ScoringInputId::PromptVaried
                    | ScoringInputId::PromptOver
                    | ScoringInputId::PromptLeaked
            );
            match prompts {
                None if of_prompts => self.warning(
                    &at,
                    "the `behavior` block has no `prompts` node, so this input never fires",
                ),
                Some(prompts)
                    if id == ScoringInputId::PromptOver
                        && prompts.asked.is_none()
                        && prompts.answered.is_none() =>
                {
                    self.warning(
                        &at,
                        "the `prompts` node has no budget, neither `asked` nor `answered`, so this input never fires",
                    );
                }
                Some(prompts) if id == ScoringInputId::PromptLeaked && prompts.marks.is_empty() => {
                    self.warning(
                        &at,
                        "the `prompts` node has no `marks`, so nothing is looked for in an answer and this input never fires",
                    );
                }
                _ => {}
            }
            if id.behavior_signal() && policy.behavior.is_none() {
                self.warning(
                    &at,
                    "the policy has no `behavior` block, so this input never fires",
                );
            }
            // The signal fires for a subject, and a signal feeds the score
            // of the kind of client that it fired for.
            if id == ScoringInputId::IdentityChange && block.subject.is_none() {
                self.warning(
                    &at,
                    "the block has no `subject` node, so this input feeds no score: the signal fires for a subject only",
                );
            }
            inputs.push(ir::ScoringInput {
                id,
                weight: input.weight.clamp(1, Limits::MAX_WEIGHT) as u8,
            });
        }

        if block.stages.len() > Limits::MAX_STAGES {
            let found = block.stages.len();
            self.error(
                "scoring.stages",
                format!("at most {}, found {found}", Limits::MAX_STAGES),
            );
        }
        let (mut below, mut left) = (0, None);
        let mut stages = Vec::new();
        for (index, stage) in block.stages.iter().take(Limits::MAX_STAGES).enumerate() {
            let at = format!("scoring.stages[{index}]");
            if !(1..=Limits::MAX_SCORE).contains(&stage.enter) {
                let message = format!("{} is outside 1 to {}", stage.enter, Limits::MAX_SCORE);
                self.error(&format!("{at}.enter"), message);
            }
            if stage.enter <= below {
                self.error(
                    &format!("{at}.enter"),
                    "a stage enters above the stage before it",
                );
            }
            below = stage.enter;
            if stage.leave > stage.enter / 2 {
                self.error(&format!("{at}.leave"), "`leave` is at most half of `enter`");
            }
            if left.is_some_and(|before| stage.leave <= before) {
                let message = "a stage leaves above the stage before it";
                self.error(&format!("{at}.leave"), message);
            }
            left = Some(stage.leave);
            let action = &stage.action;
            let hold = action.hold.as_ref().map(|text| {
                let range = (Limits::MIN_HOLD_TICKS, Limits::MAX_HOLD_TICKS);
                self.scoring_ticks(text, range, &format!("{at}.action.hold"), "10s to 24h")
            });
            // What the action says and its kind does not read.
            let said = [
                ("status", action.status.is_some()),
                ("upstream", action.upstream.is_some()),
                ("hold", hold.is_some()),
                ("delay", action.delay.is_some()),
                ("jitter", action.jitter.is_some()),
                ("body", action.body.is_some()),
                ("content-type", action.content_type.is_some()),
                ("bits", action.bits.is_some()),
                ("valid", action.valid.is_some()),
            ];
            let only = |c: &mut Self, read: &[&str], kind: &str| {
                for (name, present) in said {
                    if present && !read.contains(&name) {
                        c.error(
                            &format!("{at}.action.{name}"),
                            format!("`{name}` has no meaning for \"{kind}\""),
                        );
                    }
                }
            };
            let compiled = match action.kind {
                s::ScoringActionKind::Detect => {
                    only(self, &[], "detect");
                    ir::ScoringAction::Detect
                }
                s::ScoringActionKind::Slow => {
                    only(self, &["hold", "delay", "jitter"], "slow");
                    let (delay_ms, jitter_ms) = self.scoring_wait(action, &at);
                    ir::ScoringAction::Slow {
                        delay_ms,
                        jitter_ms,
                        hold_ticks: hold.unwrap_or(Limits::DEFAULT_HOLD_TICKS),
                    }
                }
                s::ScoringActionKind::Respond => {
                    only(self, &["hold", "status", "body", "content-type"], "respond");
                    let status = action.status.unwrap_or(Limits::DEFAULT_ANSWER_STATUS);
                    self.status(status, 200..=599, &format!("{at}.action.status"));
                    let body = action.body.clone().unwrap_or_default();
                    if body.is_empty() || body.len() > Limits::MAX_ANSWER_BYTES {
                        let message = format!(
                            "\"respond\" needs a `body` of 1 to {} bytes",
                            Limits::MAX_ANSWER_BYTES
                        );
                        self.error(&format!("{at}.action.body"), message);
                    }
                    if let Some(kind) = &action.content_type
                        && !super::traps::media_type(kind)
                    {
                        let message =
                            "a media type such as `application/json`, with at most one parameter";
                        self.error(&format!("{at}.action.content-type"), message);
                    }
                    ir::ScoringAction::Respond {
                        status,
                        body,
                        content_type: action.content_type.clone(),
                        hold_ticks: hold.unwrap_or(Limits::DEFAULT_HOLD_TICKS),
                    }
                }
                s::ScoringActionKind::Challenge => {
                    only(self, &["hold", "status", "bits", "valid"], "challenge");
                    let status = action.status.unwrap_or(Limits::DEFAULT_STATUS);
                    self.status(status, 400..=599, &format!("{at}.action.status"));
                    let bits = action.bits.unwrap_or(Limits::DEFAULT_WORK_BITS.into());
                    let range = Limits::MIN_WORK_BITS..=Limits::MAX_WORK_BITS;
                    if !range.contains(&bits) {
                        let message = format!(
                            "{bits} is outside {} to {}: each bit doubles the work, and 26 is 67 million hashes on average",
                            Limits::MIN_WORK_BITS,
                            Limits::MAX_WORK_BITS
                        );
                        self.error(&format!("{at}.action.bits"), message);
                    }
                    let valid_secs = self.scoring_valid(action, &at);
                    ir::ScoringAction::Challenge {
                        bits: bits.clamp(Limits::MIN_WORK_BITS, Limits::MAX_WORK_BITS) as u8,
                        valid_secs,
                        status,
                        hold_ticks: hold.unwrap_or(Limits::DEFAULT_HOLD_TICKS),
                    }
                }
                s::ScoringActionKind::Block => {
                    only(self, &["hold", "status"], "block");
                    let status = action.status.unwrap_or(Limits::DEFAULT_STATUS);
                    self.status(status, 400..=599, &format!("{at}.action.status"));
                    ir::ScoringAction::Block {
                        status,
                        hold_ticks: hold.unwrap_or(Limits::DEFAULT_HOLD_TICKS),
                    }
                }
                s::ScoringActionKind::Divert => {
                    only(self, &["hold", "upstream"], "divert");
                    let upstream = match &action.upstream {
                        Some(name) if !name.trim().is_empty() => name.clone(),
                        _ => {
                            self.error(&format!("{at}.action"), "\"divert\" needs `upstream`");
                            String::new()
                        }
                    };
                    ir::ScoringAction::Divert {
                        upstream,
                        hold_ticks: hold.unwrap_or(Limits::DEFAULT_HOLD_TICKS),
                    }
                }
            };
            stages.push(ir::ScoringStage {
                enter: stage.enter.clamp(1, Limits::MAX_SCORE) as u16,
                leave: stage.leave.min(stage.enter / 2) as u16,
                action: compiled,
                reason: self.reason(&action.reason, &format!("{at}.action")),
            });
        }
        let campaign = self.scoring_campaign(block, &inputs);
        let rhythm = self.scoring_rhythm(block, &inputs);
        // The input of a request that a stage held. It lifts a
        // client that is in a stage already, so something else has to
        // bring a client to one, and a stage has to hold a request.
        if inputs.iter().any(|i| i.id == ScoringInputId::Persistence) {
            let at = "scoring.inputs[persistence]";
            if !inputs.iter().any(|i| !i.id.on_top()) {
                let message = "the input counts the requests that a stage held, and nothing else brings a client to a stage: name another input";
                self.error(at, message);
            }
            if !stages.iter().any(|s| s.action.enforces()) {
                let message = "no stage of the block holds a request, so this input never fires: give a stage `slow`, `challenge`, `respond`, `divert` or `block`";
                self.warning(at, message);
            }
        }
        // What a client says that it is and is not says something more of
        // a request that did something.
        if inputs.iter().any(|i| i.id == ScoringInputId::FalseBrowser) {
            let counts =
                |i: &ir::ScoringInput| !i.id.on_top() && i.id != ir::ScoringCampaign::NOT_COUNTED;
            if !inputs.iter().any(counts) {
                let message = "the input adds to a request that has another input, and the block names none that counts: `rate-limited`, `campaign`, `persistence` and `rhythm` do not";
                self.error("scoring.inputs[false-browser]", message);
            }
        }
        if mode == Mode::Enforce && !stages.iter().any(|s| s.action.enforces()) {
            self.warning(
                "scoring.mode",
                "\"enforce\" has no stage that acts, so nothing is enforced: give a stage `slow`, `challenge`, `respond`, `divert` or `block`",
            );
        }
        Some(ir::Scoring {
            mode,
            half_life_ticks,
            inputs,
            stages,
            subject: block.subject.map(|subject| ir::ScoringSubject {
                spares: subject.spares,
            }),
            network: block.network.map(|network| ir::ScoringNetwork {
                whole: network.whole,
            }),
            global: block.scope == m::FlowScope::Global,
            campaign,
            rhythm,
        })
    }

    /// The wait of a `slow`: the least and the most more, in
    /// milliseconds. Together they are at most 30 seconds, because a
    /// request that waits holds a connection of the proxy too.
    fn scoring_wait(&mut self, action: &s::ScoringAction, at: &str) -> (u32, u32) {
        let (least, most) = (Limits::MIN_DELAY_MS, Limits::MAX_DELAY_MS);
        let read = |c: &mut Self, text: &Option<String>, name: &str, low: u32| {
            let text = text.as_ref()?;
            let at = format!("{at}.action.{name}");
            match parse_duration_ms(text) {
                Ok(ms) if (u64::from(low)..=u64::from(most)).contains(&ms) => Some(ms as u32),
                Ok(_) => {
                    c.error(&at, format!("`{text}` is outside {low}ms to 30s"));
                    None
                }
                Err(message) => {
                    c.error(&at, message);
                    None
                }
            }
        };
        let delay = read(self, &action.delay, "delay", least).unwrap_or(Limits::DEFAULT_DELAY_MS);
        let jitter = read(self, &action.jitter, "jitter", 1).unwrap_or(0);
        if delay.saturating_add(jitter) > most {
            let message = "`delay` and `jitter` together are at most 30s";
            self.error(&format!("{at}.action.jitter"), message);
        }
        (delay, jitter.min(most.saturating_sub(delay.min(most))))
    }

    /// How long a proof of a `challenge` is good for, in
    /// seconds.
    fn scoring_valid(&mut self, action: &s::ScoringAction, at: &str) -> u32 {
        let Some(text) = &action.valid else {
            return Limits::DEFAULT_WORK_VALID_SECS;
        };
        let at = format!("{at}.action.valid");
        let range = u64::from(Limits::MIN_WORK_VALID_SECS)..=u64::from(Limits::MAX_WORK_VALID_SECS);
        match parse_duration_ms(text) {
            Ok(ms) if ms % 1_000 == 0 && range.contains(&(ms / 1_000)) => (ms / 1_000) as u32,
            Ok(_) => {
                self.error(&at, format!("`{text}` is not whole seconds of 30s to 1h"));
                Limits::DEFAULT_WORK_VALID_SECS
            }
            Err(message) => {
                self.error(&at, message);
                Limits::DEFAULT_WORK_VALID_SECS
            }
        }
    }

    /// The `rhythm` node. The node and the input need each other:
    /// the node says when a client has the rhythm, and the input what a
    /// request of such a client adds when it has another input.
    fn scoring_rhythm(
        &mut self,
        block: &s::Scoring,
        inputs: &[ir::ScoringInput],
    ) -> Option<ir::ScoringRhythm> {
        use ir::ScoringRhythm as R;
        let named = inputs.iter().any(|i| i.id == ScoringInputId::Rhythm);
        let Some(node) = &block.rhythm else {
            if named {
                let message = "the input needs the `rhythm` node of the block, which says when a client has the rhythm";
                self.error("scoring.inputs[rhythm]", message);
            }
            return None;
        };
        if !named {
            let message = "the node needs `input \"rhythm\"`, which says what a request of a client with the rhythm adds to its score";
            self.error("scoring.rhythm", message);
        }
        // How a client sends says nothing of what it sends: the input is
        // given on top of another one.
        let counts =
            |i: &ir::ScoringInput| !i.id.on_top() && i.id != ir::ScoringCampaign::NOT_COUNTED;
        if !inputs.iter().any(counts) {
            let message = "a rhythm adds to a request that has another input, and the block names none that counts: `rate-limited`, `campaign`, `persistence` and `false-browser` do not";
            self.error("scoring.rhythm", message);
        }
        let mut within = |value: Option<u32>, usual: u32, range: (u32, u32), name: &str| {
            let value = value.unwrap_or(usual);
            if !(range.0..=range.1).contains(&value) {
                let message = format!("{value} is outside {} to {}", range.0, range.1);
                self.error(&format!("scoring.rhythm.{name}"), message);
            }
            value.clamp(range.0, range.1)
        };
        let run = within(
            node.run,
            R::DEFAULT_RUN.into(),
            (R::MIN_RUN, R::MAX_RUN),
            "run",
        );
        let spread = within(
            node.spread,
            R::DEFAULT_SPREAD.into(),
            (0, R::MAX_SPREAD),
            "spread",
        );
        let mut time =
            |text: &Option<String>, usual: u32, range: (u32, u32), name: &str, said: &str| {
                let Some(text) = text else {
                    return usual;
                };
                let at = format!("scoring.rhythm.{name}");
                match parse_duration_ms(text) {
                    Ok(ms) if (u64::from(range.0)..=u64::from(range.1)).contains(&ms) => ms as u32,
                    Ok(_) => {
                        self.error(&at, format!("`{text}` is outside {said}"));
                        usual
                    }
                    Err(message) => {
                        self.error(&at, message);
                        usual
                    }
                }
            };
        let pause_ms = time(
            &node.pause,
            R::DEFAULT_PAUSE_MS,
            (R::MIN_PAUSE_MS, R::MAX_PAUSE_MS),
            "pause",
            "100ms to 10s",
        );
        let idle_ms = time(
            &node.idle,
            R::DEFAULT_IDLE_MS,
            (R::MIN_IDLE_MS, R::MAX_IDLE_MS),
            "idle",
            "5s to 10m",
        );
        // A band with no room in it would count one length of a pause only.
        if idle_ms < pause_ms.saturating_mul(2) {
            let message = "the longest pause is at least twice the least: `idle` is at least two times `pause`";
            self.error("scoring.rhythm.idle", message);
        }
        Some(ir::ScoringRhythm {
            run: run as u16,
            pause_ms,
            idle_ms,
            spread: spread as u16,
        })
    }

    /// The `campaign` node. The node and the input need each
    /// other: the node says when clients are a campaign and the input what
    /// that adds.
    fn scoring_campaign(
        &mut self,
        block: &s::Scoring,
        inputs: &[ir::ScoringInput],
    ) -> Option<ir::ScoringCampaign> {
        use ir::ScoringCampaign as C;
        let named = inputs.iter().any(|i| i.id == ScoringInputId::Campaign);
        let Some(node) = &block.campaign else {
            if named {
                let message = "the input needs the `campaign` node of the block, which says when the clients with one signature are a campaign";
                self.error("scoring.inputs[campaign]", message);
            }
            return None;
        };
        if !named {
            let message = "the node needs `input \"campaign\"`, which says what a request of a campaign adds to the score of its address";
            self.error("scoring.campaign", message);
        }
        // A campaign is seen by the other inputs of its clients.
        let counts = |i: &ir::ScoringInput| !i.id.on_top() && i.id != C::NOT_COUNTED;
        if !inputs.iter().any(counts) {
            let message = "a campaign is seen by the other inputs of its clients, and the block names none that counts: `rate-limited`, `persistence`, `rhythm` and `false-browser` do not";
            self.error("scoring.campaign", message);
        }
        let window_ticks = node
            .window
            .as_ref()
            .map_or(C::DEFAULT_WINDOW_TICKS, |text| {
                let range = (C::MIN_WINDOW_TICKS, C::MAX_WINDOW_TICKS);
                self.scoring_ticks(text, range, "scoring.campaign.window", "10s to 24h")
            });
        let mut within = |value: Option<u32>, usual: u32, range: (u32, u32), name: &str| {
            let value = value.unwrap_or(usual);
            if !(range.0..=range.1).contains(&value) {
                let message = format!("{value} is outside {} to {}", range.0, range.1);
                self.error(&format!("scoring.campaign.{name}"), message);
            }
            value.clamp(range.0, range.1)
        };
        let clients = within(
            node.clients,
            C::DEFAULT_CLIENTS.into(),
            (C::MIN_CLIENTS, C::MAX_CLIENTS),
            "clients",
        );
        let min_samples = within(
            node.min_samples,
            C::DEFAULT_SAMPLES,
            (1, C::MAX_SAMPLES),
            "min-samples",
        );
        let share = within(node.share, C::DEFAULT_SHARE.into(), (1, 100), "share");
        // Fewer requests than addresses could never be: each address of a
        // campaign has one request that counts at the least.
        if min_samples < clients {
            let message = format!(
                "{min_samples} requests cannot come from {clients} different addresses: `min-samples` is at least `clients`"
            );
            self.error("scoring.campaign.min-samples", message);
        }
        Some(ir::ScoringCampaign {
            window_ticks,
            clients: clients as u16,
            min_samples,
            share: share as u8,
        })
    }
}
