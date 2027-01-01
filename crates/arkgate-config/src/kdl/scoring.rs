//! KDL reading and writing of the `scoring` block.

use ::kdl::{KdlNode, KdlValue};

use super::{Reader, Res, leaf, prop, prop_text, push_child, text, variant_name};
use crate::scoring::*;

impl Reader<'_> {
    pub(super) fn scoring(&self, node: &KdlNode) -> Res<Scoring> {
        self.entries(node, 0, 0, &[])?;
        let (mut mode, mut half_life) = (None, None);
        let (mut inputs, mut stages) = (Vec::new(), Vec::new());
        let (mut subject, mut network) = (None, None);
        let mut scope = None;
        let mut campaign = None;
        let mut rhythm = None;
        for child in self.children(node)? {
            match child.name().value() {
                "rhythm" => {
                    let names = ["run", "pause", "idle", "spread"];
                    let entries = self.entries(child, 0, 0, &names)?;
                    self.no_children(child)?;
                    let number = |name: &str| entries.prop(name).map(|e| self.integer(e));
                    let text = |name: &str| entries.prop(name).map(|e| self.string(e));
                    let value = ScoringRhythm {
                        run: number("run").transpose()?,
                        pause: text("pause").transpose()?,
                        idle: text("idle").transpose()?,
                        spread: number("spread").transpose()?,
                    };
                    self.set_once(&mut rhythm, child, value)?;
                }
                "campaign" => {
                    let names = ["window", "clients", "min-samples", "share"];
                    let entries = self.entries(child, 0, 0, &names)?;
                    self.no_children(child)?;
                    let number = |name: &str| entries.prop(name).map(|e| self.integer(e));
                    let value = ScoringCampaign {
                        window: (entries.prop("window").map(|e| self.string(e))).transpose()?,
                        clients: number("clients").transpose()?,
                        min_samples: number("min-samples").transpose()?,
                        share: number("share").transpose()?,
                    };
                    self.set_once(&mut campaign, child, value)?;
                }
                "scope" => {
                    let value = self.single_variant(child)?;
                    self.set_once(&mut scope, child, value)?;
                }
                "subject" => {
                    let entries = self.entries(child, 0, 0, &["spares"])?;
                    self.no_children(child)?;
                    let spares = entries.prop("spares").map(|e| self.boolean(e));
                    let value = ScoringSubject {
                        spares: spares.transpose()?.unwrap_or(false),
                    };
                    self.set_once(&mut subject, child, value)?;
                }
                "network" => {
                    let entries = self.entries(child, 0, 0, &["whole"])?;
                    self.no_children(child)?;
                    let whole = entries.prop("whole").map(|e| self.boolean(e));
                    let value = ScoringNetwork {
                        whole: whole.transpose()?.unwrap_or(false),
                    };
                    self.set_once(&mut network, child, value)?;
                }
                "mode" => {
                    let value = self.single_variant(child)?;
                    self.set_once(&mut mode, child, value)?;
                }
                "half-life" => {
                    let value = self.single_string(child)?;
                    self.set_once(&mut half_life, child, value)?;
                }
                "input" => {
                    let entries = self.entries(child, 1, 1, &["weight"])?;
                    self.no_children(child)?;
                    inputs.push(ScoringInput {
                        id: self.variant(entries.args[0], "scoring input")?,
                        weight: self.integer(self.need(child, &entries, "weight")?)?,
                    });
                }
                "stage" => stages.push(self.scoring_stage(child)?),
                _ => return self.unknown(child, "scoring"),
            }
        }
        Ok(Scoring {
            mode,
            half_life,
            inputs,
            stages,
            subject,
            network,
            scope: scope.unwrap_or_default(),
            campaign,
            rhythm,
        })
    }

    fn scoring_stage(&self, node: &KdlNode) -> Res<ScoringStage> {
        let props = self.entries(node, 0, 0, &["enter", "leave"])?;
        let mut action = None;
        for leaf in self.children(node)? {
            if leaf.name().value() != "action" {
                return self.unknown(leaf, "stage");
            }
            let names = [
                "reason",
                "status",
                "upstream",
                "hold",
                "delay",
                "jitter",
                "body",
                "content-type",
                "bits",
                "valid",
            ];
            let entries = self.entries(leaf, 1, 1, &names)?;
            self.no_children(leaf)?;
            let optional = |name: &str| entries.prop(name);
            let value = ScoringAction {
                kind: self.variant(entries.args[0], "scoring action")?,
                reason: self.string(self.need(leaf, &entries, "reason")?)?,
                status: optional("status").map(|e| self.integer(e)).transpose()?,
                upstream: optional("upstream").map(|e| self.string(e)).transpose()?,
                hold: optional("hold").map(|e| self.string(e)).transpose()?,
                delay: optional("delay").map(|e| self.string(e)).transpose()?,
                jitter: optional("jitter").map(|e| self.string(e)).transpose()?,
                body: optional("body").map(|e| self.string(e)).transpose()?,
                content_type: (optional("content-type").map(|e| self.string(e))).transpose()?,
                bits: optional("bits").map(|e| self.integer(e)).transpose()?,
                valid: optional("valid").map(|e| self.string(e)).transpose()?,
            };
            self.set_once(&mut action, leaf, value)?;
        }
        Ok(ScoringStage {
            enter: self.integer(self.need(node, &props, "enter")?)?,
            leave: self.integer(self.need(node, &props, "leave")?)?,
            action: self.require(action, node, "action")?,
        })
    }
}

pub(super) fn write(scoring: &Scoring) -> KdlNode {
    let mut node = KdlNode::new("scoring");
    // An empty block is still a block, so that it reads back.
    node.ensure_children();
    if let Some(mode) = &scoring.mode {
        push_child(&mut node, leaf("mode", text(&variant_name(mode))));
    }
    if let Some(half_life) = &scoring.half_life {
        push_child(&mut node, leaf("half-life", text(half_life)));
    }
    if scoring.scope != crate::model::FlowScope::default() {
        let name = variant_name(&scoring.scope);
        push_child(&mut node, leaf("scope", text(&name)));
    }
    if let Some(subject) = &scoring.subject {
        let mut child = KdlNode::new("subject");
        if subject.spares {
            prop(&mut child, "spares", KdlValue::Bool(true));
        }
        push_child(&mut node, child);
    }
    if let Some(network) = &scoring.network {
        let mut child = KdlNode::new("network");
        if network.whole {
            prop(&mut child, "whole", KdlValue::Bool(true));
        }
        push_child(&mut node, child);
    }
    if let Some(campaign) = &scoring.campaign {
        let mut child = KdlNode::new("campaign");
        if let Some(window) = &campaign.window {
            prop_text(&mut child, "window", window);
        }
        let numbers = [
            ("clients", campaign.clients),
            ("min-samples", campaign.min_samples),
            ("share", campaign.share),
        ];
        for (name, value) in numbers {
            if let Some(value) = value {
                prop(&mut child, name, KdlValue::Integer(value.into()));
            }
        }
        push_child(&mut node, child);
    }
    if let Some(rhythm) = &scoring.rhythm {
        let mut child = KdlNode::new("rhythm");
        if let Some(run) = rhythm.run {
            prop(&mut child, "run", KdlValue::Integer(run.into()));
        }
        for (name, value) in [("pause", &rhythm.pause), ("idle", &rhythm.idle)] {
            if let Some(value) = value {
                prop_text(&mut child, name, value);
            }
        }
        if let Some(spread) = rhythm.spread {
            prop(&mut child, "spread", KdlValue::Integer(spread.into()));
        }
        push_child(&mut node, child);
    }
    for input in &scoring.inputs {
        let mut child = leaf("input", text(&variant_name(&input.id)));
        prop(&mut child, "weight", KdlValue::Integer(input.weight.into()));
        push_child(&mut node, child);
    }
    for stage in &scoring.stages {
        let mut block = KdlNode::new("stage");
        prop(&mut block, "enter", KdlValue::Integer(stage.enter.into()));
        prop(&mut block, "leave", KdlValue::Integer(stage.leave.into()));
        let action = &stage.action;
        let mut child = leaf("action", text(&variant_name(&action.kind)));
        prop_text(&mut child, "reason", &action.reason);
        if let Some(status) = action.status {
            prop(&mut child, "status", KdlValue::Integer(status.into()));
        }
        if let Some(upstream) = &action.upstream {
            prop_text(&mut child, "upstream", upstream);
        }
        if let Some(bits) = action.bits {
            prop(&mut child, "bits", KdlValue::Integer(bits.into()));
        }
        let texts = [
            ("body", &action.body),
            ("content-type", &action.content_type),
            ("delay", &action.delay),
            ("jitter", &action.jitter),
            ("valid", &action.valid),
            ("hold", &action.hold),
        ];
        for (name, value) in texts {
            if let Some(value) = value {
                prop_text(&mut child, name, value);
            }
        }
        push_child(&mut block, child);
        push_child(&mut node, block);
    }
    node
}
