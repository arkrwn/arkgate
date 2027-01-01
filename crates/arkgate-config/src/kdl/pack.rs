//! KDL reading and writing of the `packs` block of a policy and of a pack
//! file.

use ::kdl::{KdlDocument, KdlNode};

use super::{
    Reader, Res, leaf, list, make_error, prop_text, push_child, text, write_action, write_mode,
    write_test, write_when,
};
use crate::model::Mode;
use crate::pack::*;

/// Where the first `/-` of a document is that stands outside a string and
/// outside a comment. A string that it cannot follow to its end counts as
/// ended at the end of its line, so a damaged document is found too often
/// and never too rarely: the parser refuses such a document anyway.
pub(super) fn slashdash(input: &str) -> Option<usize> {
    let bytes = input.as_bytes();
    let starts = |at: usize, text: &str| bytes[at..].starts_with(text.as_bytes());
    let mut at = 0;
    while at < bytes.len() {
        match bytes[at] {
            b'/' if starts(at, "/-") => return Some(at),
            b'/' if starts(at, "//") => {
                at = input[at..].find('\n').map_or(bytes.len(), |end| at + end);
            }
            b'/' if starts(at, "/*") => {
                // Block comments nest.
                let mut depth = 1;
                at += 2;
                while at < bytes.len() && depth > 0 {
                    if starts(at, "/*") {
                        depth += 1;
                        at += 2;
                    } else if starts(at, "*/") {
                        depth -= 1;
                        at += 2;
                    } else {
                        at += 1;
                    }
                }
            }
            b'#' | b'"' => {
                let hashes = bytes[at..].iter().take_while(|&&byte| byte == b'#').count();
                let open = at + hashes;
                if open >= bytes.len() || bytes[open] != b'"' {
                    // A keyword such as #true.
                    at = open.max(at + 1);
                    continue;
                }
                let quotes = if starts(open, "\"\"\"") { 3 } else { 1 };
                let close = format!("{}{}", "\"".repeat(quotes), "#".repeat(hashes));
                let mut here = open + quotes;
                let end = loop {
                    if here >= bytes.len() {
                        break bytes.len();
                    }
                    if starts(here, &close) {
                        break here + close.len();
                    }
                    if quotes == 1 && bytes[here] == b'\n' {
                        break here;
                    }
                    // An escape takes the next byte with it, in a string
                    // without hashes only.
                    here += if hashes == 0 && bytes[here] == b'\\' {
                        2
                    } else {
                        1
                    };
                };
                at = end;
            }
            _ => at += 1,
        }
    }
    None
}

impl Reader<'_> {
    pub(super) fn packs(&self, node: &KdlNode) -> Res<Packs> {
        self.entries(node, 0, 0, &[])?;
        let mut packs = Packs::default();
        for child in self.children(node)? {
            match child.name().value() {
                "use" => {
                    let entries = self.entries(child, 1, 1, &["mode"])?;
                    self.no_children(child)?;
                    // A `use` without `mode` leaves each rule as its pack
                    // wrote it, which is not the same as "enforce".
                    let mode = match entries.prop("mode") {
                        Some(_) => Some(self.mode(&entries)?),
                        None => None,
                    };
                    packs.uses.push(PackUse {
                        name: self.string(entries.args[0])?,
                        mode,
                    });
                }
                "off" => {
                    let entries = self.entries(child, 1, usize::MAX, &[])?;
                    self.no_children(child)?;
                    packs.off.extend(self.strings(&entries.args)?);
                }
                _ => return self.unknown(child, "packs"),
            }
        }
        Ok(packs)
    }

    pub(super) fn pack(&self, document: &KdlDocument) -> Res<Pack> {
        let mut head = None;
        let (mut rules, mut tests) = (Vec::new(), Vec::new());
        for node in document.nodes() {
            match node.name().value() {
                "pack" => {
                    let value = self.pack_head(node)?;
                    self.set_once(&mut head, node, value)?;
                }
                "rule" => rules.push(self.pack_rule(node)?),
                "test" => tests.push(self.test(node)?),
                other => {
                    return self.at_node(node, format!("unknown top-level node `{other}`"));
                }
            }
        }
        let Some(mut pack) = head else {
            let message = "the document is missing `pack`".to_string();
            return Err(make_error(self.input, None, message));
        };
        pack.rules = rules;
        pack.tests = tests;
        Ok(pack)
    }

    fn pack_head(&self, node: &KdlNode) -> Res<Pack> {
        let entries = self.entries(node, 1, 1, &["version"])?;
        let (mut title, mut description) = (None, None);
        let (mut author, mut license) = (None, None);
        for child in self.children(node)? {
            let slot = match child.name().value() {
                "title" => &mut title,
                "description" => &mut description,
                "author" => &mut author,
                "license" => &mut license,
                _ => return self.unknown(child, "pack"),
            };
            let value = self.single_string(child)?;
            self.set_once(slot, child, value)?;
        }
        Ok(Pack {
            pack: self.string(entries.args[0])?,
            version: self.string(self.need(node, &entries, "version")?)?,
            title: self.require(title, node, "title")?,
            description: self.require(description, node, "description")?,
            author: self.require(author, node, "author")?,
            license: self.require(license, node, "license")?,
            rules: Vec::new(),
            tests: Vec::new(),
        })
    }

    fn pack_rule(&self, node: &KdlNode) -> Res<PackRule> {
        let entries = self.entries(node, 1, 1, &["mode"])?;
        let (mut about, mut tags) = (None, None);
        let (mut when, mut action) = (None, None);
        for child in self.children(node)? {
            match child.name().value() {
                "about" => {
                    let value = self.single_string(child)?;
                    self.set_once(&mut about, child, value)?;
                }
                "tags" => {
                    let found = self.entries(child, 1, usize::MAX, &[])?;
                    self.no_children(child)?;
                    let value = self.strings(&found.args)?;
                    self.set_once(&mut tags, child, value)?;
                }
                "when" => {
                    let value = self.when(child)?;
                    self.set_once(&mut when, child, value)?;
                }
                "action" => {
                    let value = self.action(child)?;
                    self.set_once(&mut action, child, value)?;
                }
                _ => return self.unknown(child, "rule"),
            }
        }
        Ok(PackRule {
            id: self.string(entries.args[0])?,
            mode: self.mode(&entries)?,
            about: self.require(about, node, "about")?,
            tags: tags.unwrap_or_default(),
            when: self.require(when, node, "when")?,
            action: self.require(action, node, "action")?,
        })
    }
}

pub(super) fn write_packs(packs: &Packs) -> KdlNode {
    let mut node = KdlNode::new("packs");
    // An empty block is still a block, so that it reads back.
    node.ensure_children();
    for used in &packs.uses {
        let mut child = leaf("use", text(&used.name));
        match used.mode {
            Some(Mode::Shadow) => prop_text(&mut child, "mode", "shadow"),
            Some(Mode::Enforce) => prop_text(&mut child, "mode", "enforce"),
            None => {}
        }
        push_child(&mut node, child);
    }
    if !packs.off.is_empty() {
        push_child(&mut node, list("off", &packs.off));
    }
    node
}

pub(super) fn write_pack(pack: &Pack) -> KdlDocument {
    let mut document = KdlDocument::new();
    let nodes = document.nodes_mut();
    let mut head = leaf("pack", text(&pack.pack));
    prop_text(&mut head, "version", &pack.version);
    for (name, value) in [
        ("title", &pack.title),
        ("description", &pack.description),
        ("author", &pack.author),
        ("license", &pack.license),
    ] {
        push_child(&mut head, leaf(name, text(value)));
    }
    nodes.push(head);
    for rule in &pack.rules {
        let mut node = leaf("rule", text(&rule.id));
        write_mode(&mut node, rule.mode);
        push_child(&mut node, leaf("about", text(&rule.about)));
        if !rule.tags.is_empty() {
            push_child(&mut node, list("tags", &rule.tags));
        }
        push_child(&mut node, write_when(&rule.when));
        push_child(&mut node, write_action(&rule.action));
        nodes.push(node);
    }
    nodes.extend(pack.tests.iter().map(write_test));
    document
}

#[cfg(test)]
mod tests {
    use super::slashdash;

    #[test]
    fn a_slashdash_is_found_outside_strings_and_comments_only() {
        let hidden = [
            "/- rule \"x\"",
            "pack \"a\"\n/-rule \"x\" {\n}",
            "rule \"x\" { /- when { } }",
            "rule \"x\" /- \"y\"",
            "rule #\"a\"# /-b",
            "/* a /* b */ c */ /- rule",
            "path contains=\"/x\" /- about",
            "tags \"a\\\"\" /-\"b\"",
        ];
        for text in hidden {
            assert!(slashdash(text).is_some(), "{text}");
        }
        let plain = [
            "path prefix=\"/-/\"",
            "path regex=#\"[a-z/-]+\"#",
            "path regex=##\"a\"#/-\"##",
            "// a comment with /- in it\nrule \"x\"",
            "/* a /- b /* c /- */ d */ rule",
            "about \"\"\"\n  /- not hidden\n  \"\"\"",
            "about \"a \\\" /- b\"",
            "header \"X\" present=#true",
        ];
        for text in plain {
            assert_eq!(slashdash(text), None, "{text}");
        }
    }
}
