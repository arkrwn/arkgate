//! The `traps` and `answers` blocks of a policy in KDL.

use ::kdl::{KdlNode, KdlValue};

use super::{Reader, Res, int, leaf, list, prop, prop_text, push_child, text, write_mode};
use crate::trap::{AnswerHeader, Answers, Decoy, Lure, LureKind, Traps};

impl Reader<'_> {
    pub(super) fn traps(&self, node: &KdlNode) -> Res<Traps> {
        let entries = self.entries(node, 0, 0, &["mode", "status"])?;
        let mut traps = Traps {
            mode: self.mode(&entries)?,
            ..Traps::default()
        };
        if let Some(status) = entries.prop("status") {
            traps.status = Some(self.integer(status)?);
        }
        for child in self.children(node)? {
            let name = child.name().value();
            let slot = match name {
                "path" => &mut traps.paths,
                "prefix" => &mut traps.prefixes,
                "parameter" => &mut traps.parameters,
                "header" => &mut traps.headers,
                "cookie" => &mut traps.cookies,
                "credential" => &mut traps.credentials,
                "decoy" => {
                    let found = self.entries(child, 1, 1, &["status", "content-type", "body"])?;
                    self.no_children(child)?;
                    traps.decoys.push(Decoy {
                        path: self.string(found.args[0])?,
                        status: match found.prop("status") {
                            Some(status) => Some(self.integer(status)?),
                            None => None,
                        },
                        content_type: match found.prop("content-type") {
                            Some(value) => Some(self.string(value)?),
                            None => None,
                        },
                        body: self.string(self.need(child, &found, "body")?)?,
                    });
                    continue;
                }
                "lure" => {
                    let found = self.entries(child, 1, 1, &["path", "name", "text"])?;
                    self.no_children(child)?;
                    let kind = match self.string(found.args[0])?.as_str() {
                        "header" => LureKind::Header,
                        "html" => LureKind::Html,
                        "robots" => LureKind::Robots,
                        other => {
                            let message = format!(
                                "expected \"header\", \"html\" or \"robots\", found \"{other}\""
                            );
                            return self.at_entry(found.args[0], message);
                        }
                    };
                    let optional = |key: &str| match found.prop(key) {
                        Some(value) => self.string(value).map(Some),
                        None => Ok(None),
                    };
                    traps.lures.push(Lure {
                        kind,
                        path: self.string(self.need(child, &found, "path")?)?,
                        name: optional("name")?,
                        text: optional("text")?,
                    });
                    continue;
                }
                _ => return self.unknown(child, "traps"),
            };
            // A kind may be written on several lines: they add up.
            let found = self.entries(child, 1, usize::MAX, &[])?;
            self.no_children(child)?;
            slot.extend(self.strings(&found.args)?);
        }
        Ok(traps)
    }

    pub(super) fn answers(&self, node: &KdlNode) -> Res<Answers> {
        self.entries(node, 0, 0, &[])?;
        let mut answers = Answers::default();
        let (mut status, mut keep, mut body, mut delay) = (None, None, None, None);
        for child in self.children(node)? {
            match child.name().value() {
                "status" => {
                    let found = self.entries(child, 1, 1, &[])?;
                    self.no_children(child)?;
                    let value = self.integer::<u16>(found.args[0])?;
                    self.set_once(&mut status, child, value)?;
                }
                "keep" => {
                    let found = self.entries(child, 1, usize::MAX, &[])?;
                    self.no_children(child)?;
                    let mut values = Vec::new();
                    for entry in &found.args {
                        values.push(self.integer::<u16>(entry)?);
                    }
                    self.set_once(&mut keep, child, values)?;
                }
                "body" => {
                    let found = self.entries(child, 1, 1, &["content-type"])?;
                    self.no_children(child)?;
                    let kind = match found.prop("content-type") {
                        Some(value) => Some(self.string(value)?),
                        None => None,
                    };
                    let value = (self.string(found.args[0])?, kind);
                    self.set_once(&mut body, child, value)?;
                }
                "header" => {
                    let found = self.entries(child, 2, 2, &[])?;
                    self.no_children(child)?;
                    answers.headers.push(AnswerHeader {
                        name: self.string(found.args[0])?,
                        value: self.string(found.args[1])?,
                    });
                }
                "delay" => {
                    let found = self.entries(child, 1, 1, &["jitter"])?;
                    self.no_children(child)?;
                    let jitter = match found.prop("jitter") {
                        Some(value) => Some(self.string(value)?),
                        None => None,
                    };
                    let value = (self.string(found.args[0])?, jitter);
                    self.set_once(&mut delay, child, value)?;
                }
                _ => return self.unknown(child, "answers"),
            }
        }
        answers.status = status;
        answers.keep = keep.unwrap_or_default();
        if let Some((text, kind)) = body {
            answers.body = Some(text);
            answers.content_type = kind;
        }
        if let Some((least, jitter)) = delay {
            answers.delay = Some(least);
            answers.jitter = jitter;
        }
        Ok(answers)
    }
}

pub(super) fn write_traps(traps: &Traps) -> KdlNode {
    let mut node = KdlNode::new("traps");
    // An empty block is still a block, so that it reads back.
    node.ensure_children();
    write_mode(&mut node, traps.mode);
    if let Some(status) = traps.status {
        prop(&mut node, "status", KdlValue::Integer(i128::from(status)));
    }
    for (name, values) in [
        ("path", &traps.paths),
        ("prefix", &traps.prefixes),
        ("parameter", &traps.parameters),
        ("header", &traps.headers),
        ("cookie", &traps.cookies),
        ("credential", &traps.credentials),
    ] {
        if !values.is_empty() {
            push_child(&mut node, list(name, values));
        }
    }
    for decoy in &traps.decoys {
        let mut child = leaf("decoy", text(&decoy.path));
        if let Some(status) = decoy.status {
            prop(&mut child, "status", KdlValue::Integer(i128::from(status)));
        }
        if let Some(kind) = &decoy.content_type {
            prop_text(&mut child, "content-type", kind);
        }
        prop_text(&mut child, "body", &decoy.body);
        push_child(&mut node, child);
    }
    for lure in &traps.lures {
        let kind = match lure.kind {
            LureKind::Header => "header",
            LureKind::Html => "html",
            LureKind::Robots => "robots",
        };
        let mut child = leaf("lure", text(kind));
        if let Some(name) = &lure.name {
            prop_text(&mut child, "name", name);
        }
        prop_text(&mut child, "path", &lure.path);
        if let Some(words) = &lure.text {
            prop_text(&mut child, "text", words);
        }
        push_child(&mut node, child);
    }
    node
}

pub(super) fn write_answers(answers: &Answers) -> KdlNode {
    let mut node = KdlNode::new("answers");
    node.ensure_children();
    if let Some(status) = answers.status {
        push_child(&mut node, leaf("status", int(status)));
    }
    if !answers.keep.is_empty() {
        let mut child = KdlNode::new("keep");
        for status in &answers.keep {
            child.push(int(*status));
        }
        push_child(&mut node, child);
    }
    if let Some(body) = &answers.body {
        let mut child = leaf("body", text(body));
        if let Some(kind) = &answers.content_type {
            prop_text(&mut child, "content-type", kind);
        }
        push_child(&mut node, child);
    }
    for header in &answers.headers {
        let mut child = leaf("header", text(&header.name));
        child.push(text(&header.value));
        push_child(&mut node, child);
    }
    if let Some(delay) = &answers.delay {
        let mut child = leaf("delay", text(delay));
        if let Some(jitter) = &answers.jitter {
            prop_text(&mut child, "jitter", jitter);
        }
        push_child(&mut node, child);
    }
    node
}
