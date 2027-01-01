//! The `agents` block of a policy in KDL.

use ::kdl::{KdlEntry, KdlNode, KdlValue};

use super::{Reader, Res, leaf, list, prop, push_child, text};
use crate::agent::{Agent, AgentAction, Agents, Impostor};

impl Reader<'_> {
    fn agent_action(&self, node: &KdlNode) -> Res<(AgentAction, Option<u16>)> {
        let found = self.entries(node, 1, 1, &["status"])?;
        self.no_children(node)?;
        let action = match self.string(found.args[0])?.as_str() {
            "detect" => AgentAction::Detect,
            "block" => AgentAction::Block,
            other => {
                let message = format!("expected \"detect\" or \"block\", found \"{other}\"");
                return self.at_entry(found.args[0], message);
            }
        };
        let status = match found.prop("status") {
            Some(status) => Some(self.integer(status)?),
            None => None,
        };
        Ok((action, status))
    }

    fn agent(&self, node: &KdlNode) -> Res<Agent> {
        let found = self.entries(node, 1, 1, &[])?;
        let mut agent = Agent {
            name: self.string(found.args[0])?,
            ..Agent::default()
        };
        let mut action = None;
        for child in self.children(node)? {
            let slot = match child.name().value() {
                "key" => &mut agent.keys,
                "user-agent" => &mut agent.user_agents,
                "action" => {
                    let value = self.agent_action(child)?;
                    self.set_once(&mut action, child, value)?;
                    continue;
                }
                "scored" => {
                    let found = self.entries(child, 1, 1, &[])?;
                    self.no_children(child)?;
                    let value = self.boolean(found.args[0])?;
                    self.set_once(&mut agent.scored, child, value)?;
                    continue;
                }
                _ => return self.unknown(child, "agent"),
            };
            // A kind may be written on several lines: they add up.
            let found = self.entries(child, 1, usize::MAX, &[])?;
            self.no_children(child)?;
            slot.extend(self.strings(&found.args)?);
        }
        if let Some((kind, status)) = action {
            agent.action = Some(kind);
            agent.status = status;
        }
        Ok(agent)
    }

    pub(super) fn agents(&self, node: &KdlNode) -> Res<Agents> {
        self.entries(node, 0, 0, &[])?;
        let mut agents = Agents::default();
        let mut impostor = None;
        for child in self.children(node)? {
            let slot = match child.name().value() {
                "scheme" => &mut agents.scheme,
                "skew" => &mut agents.skew,
                "max-age" => &mut agents.max_age,
                "forward" => &mut agents.forward,
                "impostor" => {
                    let value = self.agent_action(child)?;
                    self.set_once(&mut impostor, child, value)?;
                    continue;
                }
                "agent" => {
                    agents.agents.push(self.agent(child)?);
                    continue;
                }
                _ => return self.unknown(child, "agents"),
            };
            let found = self.entries(child, 1, 1, &[])?;
            self.no_children(child)?;
            let value = self.string(found.args[0])?;
            self.set_once(slot, child, value)?;
        }
        agents.impostor = impostor.map(|(action, status)| Impostor { action, status });
        Ok(agents)
    }
}

fn write_action(name: &str, action: AgentAction, status: Option<u16>) -> KdlNode {
    let kind = match action {
        AgentAction::Detect => "detect",
        AgentAction::Block => "block",
    };
    let mut node = leaf(name, text(kind));
    if let Some(status) = status {
        prop(&mut node, "status", KdlValue::Integer(i128::from(status)));
    }
    node
}

pub(super) fn write_agents(agents: &Agents) -> KdlNode {
    let mut node = KdlNode::new("agents");
    // An empty block is still a block, so that it reads back.
    node.ensure_children();
    for (name, value) in [
        ("scheme", &agents.scheme),
        ("skew", &agents.skew),
        ("max-age", &agents.max_age),
        ("forward", &agents.forward),
    ] {
        if let Some(value) = value {
            push_child(&mut node, leaf(name, text(value)));
        }
    }
    if let Some(impostor) = &agents.impostor {
        let child = write_action("impostor", impostor.action, impostor.status);
        push_child(&mut node, child);
    }
    for agent in &agents.agents {
        let mut child = leaf("agent", text(&agent.name));
        child.ensure_children();
        for (name, values) in [("key", &agent.keys), ("user-agent", &agent.user_agents)] {
            if !values.is_empty() {
                push_child(&mut child, list(name, values));
            }
        }
        if let Some(action) = agent.action {
            push_child(&mut child, write_action("action", action, agent.status));
        } else if let Some(status) = agent.status {
            // A status without an action is no policy that compiles. It
            // is written so that the compiler says so.
            let mut lone = leaf("action", text("detect"));
            prop(&mut lone, "status", KdlValue::Integer(i128::from(status)));
            push_child(&mut child, lone);
        }
        if let Some(scored) = agent.scored {
            push_child(
                &mut child,
                leaf("scored", KdlEntry::new(KdlValue::Bool(scored))),
            );
        }
        push_child(&mut node, child);
    }
    node
}
