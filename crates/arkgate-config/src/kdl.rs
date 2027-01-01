//! Mapping between KDL 2.0.0 documents and the model.
//!
//! JSON and TOML need no mapping because they use the serde representation.
//! The KDL shape is documented in `docs/config-kdl.md`.
//!
//! Reading is strict: an unknown node, an unknown property, a repeated
//! property, an unexpected argument, a type annotation, or a value of the
//! wrong type is an error with a line and column. Nothing is ignored.

use ::kdl::{KdlDocument, KdlEntry, KdlNode, KdlValue};

use crate::error::ConfigError;
use crate::model::*;

mod agent;
mod pack;
mod scoring;
mod trap;

/// The parser can read what is behind `/-` twice, so a block there doubles the
/// time for everything in it, and blocks inside each other multiply. This
/// limits the size of a document times that factor.
const MAX_PARSER_WORK: usize = 4 << 20;

/// Where the first `/-` with a block starts that makes the document too slow to
/// parse. It knows neither strings nor nesting, because a damaged document can
/// mislead about both. So it can count too many but never too few.
fn hidden_block_past_limit(input: &str) -> Option<usize> {
    let (mut work, mut at) = (input.len(), 0);
    while let Some(hidden) = input[at..].find("/-").map(|found| at + found) {
        let block = hidden + 2 + input[hidden + 2..].find('{')?;
        // A hidden node with a hidden block is read twice for each of them.
        let both = input[hidden + 2..block].contains("/-");
        work = work.saturating_mul(if both { 4 } else { 2 });
        at = block;
        if work > MAX_PARSER_WORK {
            return Some(hidden);
        }
    }
    None
}

/// The document with `/_` for each `/-` that seems to be in a string or in a
/// comment line, such as the path "/group/app/-/jobs". Every offset stays.
///
/// This is a guess, and [`from_str`] does not trust it: outside of strings and
/// comments `/_` is never valid KDL. So when the parser accepts this copy, the
/// guess was right, and the document itself has no other hidden blocks.
fn without_quoted_dashes(input: &str) -> String {
    let mut copy = String::with_capacity(input.len());
    for line in input.split_inclusive('\n') {
        let comment = line.trim_start().starts_with("//");
        let (mut quoted, mut escaped, mut slash) = (false, false, false);
        for c in line.chars() {
            let hide = slash && c == '-' && (quoted || comment);
            copy.push(if hide { '_' } else { c });
            if c == '"' && !escaped {
                quoted = !quoted;
            }
            escaped = c == '\\' && !escaped;
            slash = c == '/';
        }
    }
    copy
}

/// A character that can make a policy read differently from what it does.
///
/// KDL ends a line at more characters than an editor or a page shows as a
/// line break, so `// a comment` followed by one of them and a rule is one
/// line to a reader and two to the parser. Characters that change the
/// direction of text reorder what a reader sees. Neither has a use in a
/// policy, so both are refused wherever they stand, comments included.
///
/// The admin UI relies on this. It switches a rule off by writing the marker
/// `//- ` in front of every line of the rule, which is a comment and costs the
/// parser nothing. That is safe only because a line of a policy ends at `\n`
/// or `\r\n` and nowhere else: a character that ended a comment early, where
/// the UI saw no line break, would leave live text behind the marker. Do not
/// take a character out of this list without changing the UI
/// (`crates/arkgate-admin/ui/rule-order.js`, `ODD_BREAK`) and the test
/// `crates/arkgate-policy/tests/rule_off.rs`.
pub fn misleading(c: char) -> bool {
    (c.is_control() && !matches!(c, '\n' | '\t' | '\r'))
        || matches!(
            c,
            '\u{061c}'
                | '\u{200e}'
                | '\u{200f}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{202a}'..='\u{202e}'
                | '\u{2066}'..='\u{2069}'
                | '\u{feff}'
        )
}

fn parse(input: &str) -> Result<KdlDocument, ConfigError> {
    let mut before = None;
    for (at, c) in input.char_indices() {
        // A carriage return is a part of a line break or it is refused.
        let alone = before == Some('\r') && c != '\n';
        if misleading(c) || alone {
            let (at, c) = if alone { (at - 1, '\r') } else { (at, c) };
            let message = format!(
                "the character U+{:04X} is not allowed in a policy, also not in a comment",
                c as u32
            );
            return Err(make_error(input, Some(at), message));
        }
        before = Some(c);
    }
    if before == Some('\r') {
        let message = "the character U+000D is not allowed in a policy, also not in a comment";
        return Err(make_error(input, Some(input.len() - 1), message.into()));
    }
    KdlDocument::parse_v2(input).map_err(|error| {
        let (message, offset) = match error.diagnostics.first() {
            Some(diagnostic) => {
                let mut message = diagnostic
                    .message
                    .clone()
                    .or_else(|| diagnostic.label.clone())
                    .unwrap_or_else(|| "invalid KDL".to_string());
                if let Some(help) = &diagnostic.help {
                    message.push_str(" (");
                    message.push_str(help);
                    message.push(')');
                }
                (message, Some(diagnostic.span.offset()))
            }
            None => ("invalid KDL".to_string(), None),
        };
        make_error(input, offset, message)
    })
}

/// Parses a KDL document into a policy, with line and column on errors.
pub fn from_str(input: &str) -> Result<Policy, ConfigError> {
    if hidden_block_past_limit(input).is_some() {
        let copy = without_quoted_dashes(input);
        if let Some(at) = hidden_block_past_limit(&copy) {
            let message = "too many blocks behind /- for a document of this size. Use // or /* */ for some of them".to_string();
            return Err(make_error(input, Some(at), message));
        }
        parse(&copy)?;
    }
    let document = parse(input)?;
    Reader { input }.policy(&document)
}

/// Parses a KDL document into a rule pack, with line and column
/// on errors. A pack is read by people who decide whether to run it, so
/// nothing in it is behind `/-`: what the file shows is what the pack is.
pub fn pack_from_str(input: &str) -> Result<crate::pack::Pack, ConfigError> {
    if let Some(at) = pack::slashdash(input) {
        let message = "a pack has nothing behind /-: remove what it does not run".to_string();
        return Err(make_error(input, Some(at), message));
    }
    let document = parse(input)?;
    Reader { input }.pack(&document)
}

/// Writes one rule as the node that a policy holds, for a tool that shows
/// a rule or puts it into a policy text.
pub fn rule_to_string(rule: &Rule) -> String {
    let mut document = KdlDocument::new();
    document.nodes_mut().push(write_rule(rule));
    document.autoformat();
    document.to_string()
}

/// Writes a rule pack as a KDL document that [`pack_from_str`] parses back
/// to an equal pack.
pub fn pack_to_string(pack: &crate::pack::Pack) -> String {
    let mut document = pack::write_pack(pack);
    document.autoformat();
    document.to_string()
}

/// Writes a policy as a KDL document that [`from_str`] parses back to an equal policy.
pub fn to_string(policy: &Policy) -> Result<String, ConfigError> {
    let mut document = KdlDocument::new();
    let nodes = document.nodes_mut();

    let mut version = KdlNode::new("schema-version");
    version.push(int(policy.schema_version));
    nodes.push(version);

    for group in &policy.cidr_lists {
        let mut node = leaf("cidr-list", text(&group.id));
        for network in &group.networks {
            node.push(text(network));
        }
        nodes.push(node);
    }
    if !policy.trust.is_empty() {
        let mut trust = KdlNode::new("trust");
        for ingress in &policy.trust {
            push_child(&mut trust, write_ingress(ingress));
        }
        nodes.push(trust);
    }
    if let Some(path) = &policy.crs {
        let mut node = leaf("crs", text(path));
        if let Some(default) = &policy.crs_default {
            write_crs(&mut node, default);
        }
        nodes.push(node);
    }
    if let Some(behavior) = &policy.behavior {
        nodes.push(write_behavior(behavior));
    }
    if let Some(scoring) = &policy.scoring {
        nodes.push(scoring::write(scoring));
    }
    nodes.extend(policy.routes.iter().map(write_route));
    nodes.extend(policy.flows.iter().map(write_flow));
    nodes.extend(policy.rules.iter().map(write_rule));
    if !policy.packs.is_empty() {
        nodes.push(pack::write_packs(&policy.packs));
    }
    if let Some(traps) = &policy.traps {
        nodes.push(trap::write_traps(traps));
    }
    if let Some(answers) = &policy.answers {
        nodes.push(trap::write_answers(answers));
    }
    if let Some(agents) = &policy.agents {
        nodes.push(agent::write_agents(agents));
    }
    nodes.extend(policy.exceptions.iter().map(write_exception));
    nodes.extend(policy.tests.iter().map(write_test));

    document.autoformat();
    Ok(document.to_string())
}

// ---------------------------------------------------------------------------
// Writing
// ---------------------------------------------------------------------------

fn text(value: &str) -> KdlEntry {
    KdlEntry::new(KdlValue::String(value.to_string()))
}

fn int(value: impl Into<i128>) -> KdlEntry {
    KdlEntry::new(KdlValue::Integer(value.into()))
}

fn number(value: f64) -> KdlValue {
    // Whole numbers are written as integers so that `gt=100` stays readable.
    if value.fract() == 0.0 && value.abs() < 9_007_199_254_740_992.0 {
        KdlValue::Integer(value as i128)
    } else {
        KdlValue::Float(value)
    }
}

fn prop(node: &mut KdlNode, key: &str, value: KdlValue) {
    node.push(KdlEntry::new_prop(key, value));
}

fn prop_text(node: &mut KdlNode, key: &str, value: &str) {
    prop(node, key, KdlValue::String(value.to_string()));
}

fn push_child(parent: &mut KdlNode, child: KdlNode) {
    parent.ensure_children().nodes_mut().push(child);
}

fn leaf(name: &str, entry: KdlEntry) -> KdlNode {
    let mut node = KdlNode::new(name);
    node.push(entry);
    node
}

fn list(name: &str, values: &[String]) -> KdlNode {
    let mut node = KdlNode::new(name);
    for value in values {
        node.push(text(value));
    }
    node
}

fn write_ingress(ingress: &Ingress) -> KdlNode {
    let mut node = leaf("ingress", text(&ingress.id));
    let peers = match &ingress.peer_cidrs {
        PeerCidrs::Inline(values) => list("peer-cidrs", values),
        PeerCidrs::Named { list } => {
            let mut child = KdlNode::new("peer-cidrs");
            prop_text(&mut child, "list", list);
            child
        }
    };
    push_child(&mut node, peers);
    push_child(
        &mut node,
        leaf(
            "mtls-required",
            KdlEntry::new(KdlValue::Bool(ingress.mtls_required)),
        ),
    );
    let mut client_ip = KdlNode::new("client-ip");
    match &ingress.client_ip {
        ClientIpSource::Header(name) => prop_text(&mut client_ip, "header", name),
        ClientIpSource::ForwardedFor { trusted_hops } => prop(
            &mut client_ip,
            "forwarded-for-hops",
            KdlValue::Integer(i128::from(*trusted_hops)),
        ),
    }
    push_child(&mut node, client_ip);
    node
}

fn write_route(route: &Route) -> KdlNode {
    let mut node = leaf("route", text(&route.id));

    let mut matcher = KdlNode::new("match");
    if let Some(host) = &route.matcher.host {
        prop_text(&mut matcher, "host", host);
    }
    if let [method] = route.matcher.methods.as_slice() {
        prop_text(&mut matcher, "method", method);
    }
    if let Some(path) = &route.matcher.path {
        prop_text(&mut matcher, "path", path);
    }
    if let Some(prefix) = &route.matcher.path_prefix {
        prop_text(&mut matcher, "path-prefix", prefix);
    }
    if route.matcher.methods.len() > 1 {
        push_child(&mut matcher, list("methods", &route.matcher.methods));
    }
    push_child(&mut node, matcher);

    push_child(&mut node, leaf("upstream", text(&route.upstream)));
    push_child(
        &mut node,
        leaf(
            "on-engine-error",
            text(match route.on_engine_error {
                FailPolicy::FailOpen => "fail-open",
                FailPolicy::FailClosed => "fail-closed",
            }),
        ),
    );
    if let Some(c) = &route.cors {
        let mut child = KdlNode::new("cors");
        prop(&mut child, "credentials", KdlValue::Bool(c.credentials));
        prop(&mut child, "max-age", KdlValue::Integer(c.max_age.into()));
        for (key, values) in [
            ("origins", &c.origins),
            ("methods", &c.methods),
            ("headers", &c.headers),
            ("expose", &c.expose),
        ] {
            if !values.is_empty() {
                push_child(&mut child, list(key, values));
            }
        }
        push_child(&mut node, child);
    }
    if let Some(body) = &route.body {
        push_child(&mut node, write_body(body));
    }
    if let Some(rewrite) = &route.rewrite {
        push_child(&mut node, write_rewrite(rewrite));
    }
    if let Some(transform) = &route.transform_response {
        push_child(&mut node, write_transform_response(transform));
    }
    if let Some(cache) = &route.cache_response {
        let mut child = KdlNode::new("cache-response");
        push_child(&mut child, leaf("ttl", int(cache.ttl)));
        if let Some(max_bytes) = cache.max_bytes {
            push_child(&mut child, leaf("max-bytes", int(max_bytes)));
        }
        push_child(&mut child, list("content-type", &cache.content_types));
        if !cache.vary.is_empty() {
            push_child(&mut child, list("vary", &cache.vary));
        }
        push_child(&mut node, child);
    }
    if let Some(compress) = &route.compress_response {
        push_child(&mut node, write_compress_response(compress));
    }
    if let Some(aggregate) = &route.aggregate_response {
        push_child(&mut node, write_aggregate_response(aggregate));
    }
    if let Some(ws) = &route.ws_message {
        push_child(&mut node, write_ws_message(ws));
    }
    if let Some(grpc) = &route.grpc {
        push_child(&mut node, write_grpc(grpc));
    }
    if let Some(crs) = &route.crs {
        let mut child = KdlNode::new("crs");
        write_crs(&mut child, crs);
        push_child(&mut node, child);
    } else if route.crs_off {
        push_child(&mut node, leaf("crs", text("off")));
    }
    if let Some(behavior) = &route.behavior {
        let mut child = KdlNode::new("behavior");
        prop_text(&mut child, "role", &variant_name(&behavior.role));
        if let Some(account) = &behavior.account {
            let mut leaf = KdlNode::new("account");
            prop_text(&mut leaf, "json", &account.json);
            prop(&mut leaf, "lowercase", KdlValue::Bool(account.lowercase));
            push_child(&mut child, leaf);
        }
        if !behavior.failure_status.is_empty() {
            let mut leaf = KdlNode::new("failure-status");
            for status in &behavior.failure_status {
                leaf.push(int(*status));
            }
            push_child(&mut child, leaf);
        }
        if let Some(id) = &behavior.id {
            let mut leaf = KdlNode::new("id");
            if let Some(segment) = id.segment {
                prop(&mut leaf, "segment", KdlValue::Integer(i128::from(segment)));
            }
            if let Some(query) = &id.query {
                prop_text(&mut leaf, "query", query);
            }
            if let Some(kind) = &id.kind {
                prop_text(&mut leaf, "kind", kind);
            }
            push_child(&mut child, leaf);
        }
        for gives in &behavior.gives {
            let mut leaf = leaf("gives", text(&gives.kind));
            prop_text(&mut leaf, "json", &gives.json);
            push_child(&mut child, leaf);
        }
        for (name, places) in [("prompt", &behavior.prompt), ("answer", &behavior.answer)] {
            for place in places {
                let mut leaf = KdlNode::new(name);
                prop_text(&mut leaf, "json", &place.json);
                push_child(&mut child, leaf);
            }
        }
        push_child(&mut node, child);
    }
    for rule in &route.rules {
        push_child(&mut node, write_rule(rule));
    }
    for limit in &route.rate_limits {
        push_child(&mut node, write_rate_limit(limit));
    }
    node
}

/// The name of a variant without data, as JSON and TOML spell it.
fn variant_name<T: serde::Serialize>(value: &T) -> String {
    match serde_json::to_value(value) {
        Ok(serde_json::Value::String(name)) => name,
        _ => String::new(),
    }
}

fn write_behavior(behavior: &Behavior) -> KdlNode {
    let mut node = KdlNode::new("behavior");
    // An empty block is still a block, so that it reads back.
    node.ensure_children();
    if let Some(mode) = &behavior.mode {
        push_child(&mut node, leaf("mode", text(&variant_name(mode))));
    }
    if behavior.scope != FlowScope::default() {
        let name = variant_name(&behavior.scope);
        push_child(&mut node, leaf("scope", text(&name)));
    }
    if behavior.on_store_error != BehaviorStoreError::default() {
        let name = variant_name(&behavior.on_store_error);
        push_child(&mut node, leaf("on-store-error", text(&name)));
    }
    if behavior.on_error != BehaviorError::default() {
        let name = variant_name(&behavior.on_error);
        push_child(&mut node, leaf("on-error", text(&name)));
    }
    for entity in &behavior.entities {
        let mut child = leaf("entity", text(&variant_name(&entity.kind)));
        if let Some(factor) = entity.factor {
            prop(&mut child, "factor", KdlValue::Integer(factor.into()));
        }
        push_child(&mut node, child);
    }
    for signal in &behavior.signals {
        let mut child = leaf("signal", text(&variant_name(&signal.id)));
        if let Some(window) = &signal.window {
            prop_text(&mut child, "window", window);
        }
        for (key, value) in [
            ("min-samples", signal.min_samples),
            ("distinct", signal.distinct),
            ("weight", Some(signal.weight)),
        ] {
            if let Some(value) = value {
                prop(&mut child, key, KdlValue::Integer(value.into()));
            }
        }
        push_child(&mut node, child);
    }
    if let Some(order) = &behavior.order {
        let mut child = KdlNode::new("order");
        // An order without a route is still an order, so that it reads back.
        child.ensure_children();
        if let Some(gap) = &order.gap {
            prop_text(&mut child, "gap", gap);
        }
        if !order.first.is_empty() {
            let mut first = KdlNode::new("first");
            for route in &order.first {
                first.push(text(route));
            }
            push_child(&mut child, first);
        }
        for step in &order.after {
            let mut after = leaf("after", text(&step.route));
            for route in &step.next {
                after.push(text(route));
            }
            push_child(&mut child, after);
        }
        push_child(&mut node, child);
    }
    if let Some(given) = &behavior.given {
        let mut child = KdlNode::new("given");
        if let Some(keep) = &given.keep {
            prop_text(&mut child, "keep", keep);
        }
        for (key, value) in [("memory", given.memory), ("max-bytes", given.max_bytes)] {
            if let Some(value) = value {
                prop(&mut child, key, KdlValue::Integer(value.into()));
            }
        }
        if let Some(holder) = &given.holder {
            let mut leaf = KdlNode::new("holder");
            for (key, value) in [("cookie", &holder.cookie), ("header", &holder.header)] {
                if let Some(value) = value {
                    prop_text(&mut leaf, key, value);
                }
            }
            push_child(&mut child, leaf);
        }
        push_child(&mut node, child);
    }
    if let Some(shapes) = &behavior.shapes {
        let mut child = KdlNode::new("shapes");
        if let Some(keep) = &shapes.keep {
            prop_text(&mut child, "keep", keep);
        }
        for (key, value) in [("many", shapes.many), ("share", shapes.share)] {
            if let Some(value) = value {
                prop(&mut child, key, KdlValue::Integer(value.into()));
            }
        }
        if let Some(header) = &shapes.header {
            prop_text(&mut child, "header", header);
        }
        if let Some(holder) = &shapes.holder {
            let mut leaf = KdlNode::new("holder");
            for (key, value) in [("cookie", &holder.cookie), ("header", &holder.header)] {
                if let Some(value) = value {
                    prop_text(&mut leaf, key, value);
                }
            }
            push_child(&mut child, leaf);
        }
        if !shapes.listed.is_empty() {
            let mut leaf = KdlNode::new("listed");
            for shape in &shapes.listed {
                leaf.push(text(shape));
            }
            push_child(&mut child, leaf);
        }
        push_child(&mut node, child);
    }
    if let Some(prompts) = &behavior.prompts {
        let mut child = KdlNode::new("prompts");
        if let Some(keep) = &prompts.keep {
            prop_text(&mut child, "keep", keep);
        }
        if let Some(tries) = prompts.tries {
            prop(&mut child, "tries", KdlValue::Integer(tries.into()));
        }
        if let Some(window) = &prompts.window {
            prop_text(&mut child, "window", window);
        }
        for (key, value) in [("asked", prompts.asked), ("answered", prompts.answered)] {
            if let Some(value) = value {
                prop(&mut child, key, KdlValue::Integer(value.into()));
            }
        }
        if let Some(over) = &prompts.over {
            prop_text(&mut child, "over", &variant_name(over));
        }
        if let Some(leak) = &prompts.leak {
            prop_text(&mut child, "leak", &variant_name(leak));
        }
        if let Some(holder) = &prompts.holder {
            let mut leaf = KdlNode::new("holder");
            for (key, value) in [("cookie", &holder.cookie), ("header", &holder.header)] {
                if let Some(value) = value {
                    prop_text(&mut leaf, key, value);
                }
            }
            push_child(&mut child, leaf);
        }
        if !prompts.marks.is_empty() {
            let mut leaf = KdlNode::new("marks");
            for mark in &prompts.marks {
                leaf.push(text(mark));
            }
            push_child(&mut child, leaf);
        }
        push_child(&mut node, child);
    }
    for score in &behavior.scores {
        let mut child = leaf("score", text(&variant_name(&score.id)));
        if let Some(half_life) = &score.half_life {
            prop_text(&mut child, "half-life", half_life);
        }
        for stage in &score.stages {
            let mut block = KdlNode::new("stage");
            prop(&mut block, "enter", KdlValue::Integer(stage.enter.into()));
            prop(&mut block, "leave", KdlValue::Integer(stage.leave.into()));
            let mut action = leaf("action", text(&variant_name(&stage.action.kind)));
            prop_text(&mut action, "reason", &stage.action.reason);
            push_child(&mut block, action);
            push_child(&mut child, block);
        }
        push_child(&mut node, child);
    }
    node
}

fn write_flow(flow: &Flow) -> KdlNode {
    let mut node = leaf("flow", text(&flow.id));
    push_child(&mut node, leaf("mode", text(&variant_name(&flow.mode))));
    if flow.bind != FlowBind::default() {
        push_child(&mut node, leaf("bind", text(&variant_name(&flow.bind))));
    }
    if flow.carrier != FlowCarrier::default() {
        let name = variant_name(&flow.carrier);
        push_child(&mut node, leaf("carrier", text(&name)));
    }
    push_child(&mut node, leaf("expires", text(&flow.expires)));
    if let Some(reject) = &flow.reject {
        let mut child = KdlNode::new("reject");
        prop(
            &mut child,
            "status",
            KdlValue::Integer(reject.status.into()),
        );
        push_child(&mut node, child);
    }
    for part in &flow.pin {
        push_child(&mut node, write_key_part("pin", part));
    }
    if let Some(strikes) = flow.strikes {
        push_child(&mut node, leaf("strikes", int(strikes)));
    }
    if let Some(decoy) = &flow.decoy {
        push_child(&mut node, leaf("decoy", text(decoy)));
    }
    if flow.scope != FlowScope::default() {
        push_child(&mut node, leaf("scope", text(&variant_name(&flow.scope))));
    }
    if let Some(policy) = &flow.on_store_error {
        let name = variant_name(policy);
        push_child(&mut node, leaf("on-store-error", text(&name)));
    }
    if let Some(budget) = flow.budget {
        push_child(&mut node, leaf("budget", int(budget)));
    }
    for guard in &flow.guards {
        let mut child = KdlNode::new("guard");
        prop_text(&mut child, "path-prefix", &guard.path_prefix);
        if let Some(host) = &guard.host {
            prop_text(&mut child, "host", host);
        }
        if !guard.open.is_empty() {
            push_child(&mut child, list("open", &guard.open));
        }
        push_child(&mut node, child);
    }
    for step in &flow.steps {
        let mut child = leaf("step", text(&step.id));
        prop_text(&mut child, "route", &step.route);
        for line in &step.after {
            push_child(&mut child, list("after", line));
        }
        if step.once {
            push_child(&mut child, KdlNode::new("once"));
        }
        if step.end {
            push_child(&mut child, KdlNode::new("end"));
        }
        if !step.success.is_empty() {
            let mut leaf = KdlNode::new("success");
            for status in &step.success {
                leaf.push(int(*status));
            }
            push_child(&mut child, leaf);
        }
        if let Some([x, y]) = step.at {
            let mut leaf = KdlNode::new("at");
            leaf.push(int(x));
            leaf.push(int(y));
            push_child(&mut child, leaf);
        }
        if let Some(gap) = &step.gap {
            let mut leaf = KdlNode::new("gap");
            if let Some(min) = &gap.min {
                prop_text(&mut leaf, "min", min);
            }
            if let Some(max) = &gap.max {
                prop_text(&mut leaf, "max", max);
            }
            push_child(&mut child, leaf);
        }
        for value in &step.values {
            let mut leaf = leaf("value", text(&value.name));
            if let Some(header) = &value.header {
                prop_text(&mut leaf, "header", header);
            }
            if let Some(json) = &value.json {
                prop_text(&mut leaf, "json", json);
            }
            push_child(&mut child, leaf);
        }
        if let Some(tries) = step.tries {
            push_child(&mut child, leaf("tries", int(tries)));
        }
        push_child(&mut node, child);
    }
    node
}

/// A key part as a node of this name, the form that `key_part` reads.
fn write_key_part(name: &str, part: &KeyPart) -> KdlNode {
    match part {
        KeyPart::ClientIp => leaf(name, text("client-ip")),
        KeyPart::ClientPrefix { v4, v6 } => {
            let mut key = leaf(name, text("client-prefix"));
            prop(&mut key, "v4", KdlValue::Integer(i128::from(*v4)));
            prop(&mut key, "v6", KdlValue::Integer(i128::from(*v6)));
            key
        }
        KeyPart::Host => leaf(name, text("host")),
        KeyPart::Method => leaf(name, text("method")),
        KeyPart::JwtSubject => leaf(name, text("jwt-subject")),
        KeyPart::Header(header) => {
            let mut key = leaf(name, text("header"));
            key.push(text(header));
            key
        }
        KeyPart::Json {
            pointer,
            lowercase,
            hash,
        } => {
            let mut key = leaf(name, text("json"));
            key.push(text(pointer));
            if *lowercase {
                prop(&mut key, "lowercase", KdlValue::Bool(true));
            }
            if *hash {
                prop(&mut key, "hash", KdlValue::Bool(true));
            }
            key
        }
    }
}

fn write_rewrite(rewrite: &Rewrite) -> KdlNode {
    let mut node = KdlNode::new("rewrite");
    for header in &rewrite.request_headers {
        let mut child = KdlNode::new("request-header");
        child.push(text(&header.name));
        if let Some(value) = &header.set {
            prop_text(&mut child, "set", value);
        }
        if header.remove {
            prop(&mut child, "remove", KdlValue::Bool(true));
        }
        push_child(&mut node, child);
    }
    if let Some(host) = &rewrite.host {
        push_child(&mut node, leaf("host", text(host)));
    }
    if rewrite.strip_prefix.is_some() || rewrite.prepend_prefix.is_some() {
        let mut child = KdlNode::new("path");
        if let Some(prefix) = &rewrite.strip_prefix {
            prop_text(&mut child, "strip-prefix", prefix);
        }
        if let Some(prefix) = &rewrite.prepend_prefix {
            prop_text(&mut child, "prepend-prefix", prefix);
        }
        push_child(&mut node, child);
    }
    node
}

fn write_transform_response(transform: &TransformResponse) -> KdlNode {
    let mut node = KdlNode::new("transform-response");
    if let Some(max_bytes) = transform.max_bytes {
        push_child(&mut node, leaf("max-bytes", int(max_bytes)));
    }
    let mut json = KdlNode::new("json");
    for operation in &transform.json.operations {
        push_child(
            &mut json,
            match operation {
                TransformOp::Remove { pointer } => leaf("remove", text(pointer)),
                TransformOp::Rename { pointer, to } => {
                    let mut child = leaf("rename", text(pointer));
                    prop_text(&mut child, "to", to);
                    child
                }
                TransformOp::Keep { pointers } => list("keep", pointers),
            },
        );
    }
    push_child(&mut node, json);
    node
}

fn write_compress_response(compress: &CompressResponse) -> KdlNode {
    let mut node = KdlNode::new("compress-response");
    if !compress.codings.is_empty() {
        push_child(&mut node, list("coding", &compress.codings));
    }
    if let Some(level) = compress.level {
        push_child(&mut node, leaf("level", int(level)));
    }
    if let Some(min_bytes) = compress.min_bytes {
        push_child(&mut node, leaf("min-bytes", int(min_bytes)));
    }
    if let Some(max_bytes) = compress.max_bytes {
        push_child(&mut node, leaf("max-bytes", int(max_bytes)));
    }
    if !compress.content_types.is_empty() {
        push_child(&mut node, list("content-type", &compress.content_types));
    }
    node
}

fn write_aggregate_response(aggregate: &AggregateResponse) -> KdlNode {
    let mut node = KdlNode::new("aggregate-response");
    push_child(&mut node, leaf("timeout", text(&aggregate.timeout)));
    if let Some(timeout) = &aggregate.backend_timeout {
        push_child(&mut node, leaf("backend-timeout", text(timeout)));
    }
    if let Some(max_bytes) = aggregate.max_bytes {
        push_child(&mut node, leaf("max-bytes", int(max_bytes)));
    }
    if let Some(max_bytes) = aggregate.max_total_bytes {
        push_child(&mut node, leaf("max-total-bytes", int(max_bytes)));
    }
    if aggregate.on_failure == AggregateFailure::Partial {
        push_child(&mut node, leaf("on-failure", text("partial")));
    }
    for backend in &aggregate.backends {
        let mut child = KdlNode::new("backend");
        child.push(text(&backend.upstream));
        prop_text(&mut child, "path", &backend.path);
        prop_text(&mut child, "key", &backend.key);
        for header in &backend.forward_headers {
            push_child(&mut child, leaf("forward-header", text(header)));
        }
        push_child(&mut node, child);
    }
    node
}

fn write_grpc(grpc: &Grpc) -> KdlNode {
    let mut node = KdlNode::new("grpc");
    // An empty block is still a block, so that it reads back.
    node.ensure_children();
    for (name, value) in [
        ("max-message-bytes", grpc.max_message_bytes),
        ("max-stream-bytes", grpc.max_stream_bytes),
    ] {
        if let Some(value) = value {
            push_child(&mut node, leaf(name, int(value)));
        }
    }
    if let Some(deadline) = &grpc.deadline {
        push_child(&mut node, leaf("deadline", text(deadline)));
    }
    node
}

fn write_ws_message(ws: &WsMessage) -> KdlNode {
    let mut node = KdlNode::new("ws-message");
    // An empty block is still a block, so that it reads back.
    node.ensure_children();
    push_child(&mut node, leaf("mode", text(&variant_name(&ws.mode))));
    for (name, value) in [
        ("max-frame-bytes", ws.max_frame_bytes),
        ("max-message-bytes", ws.max_message_bytes),
    ] {
        if let Some(value) = value {
            push_child(&mut node, leaf(name, int(value)));
        }
    }
    if let Some(fragments) = ws.max_fragments {
        push_child(&mut node, leaf("max-fragments", int(u64::from(fragments))));
    }
    if let Some(deadline) = &ws.deadline {
        push_child(&mut node, leaf("deadline", text(deadline)));
    }
    if let Some(rate) = ws.rate {
        push_child(&mut node, leaf("rate", int(u64::from(rate))));
    }
    if ws.on_uninspectable != WsUninspectable::default() {
        let name = variant_name(&ws.on_uninspectable);
        push_child(&mut node, leaf("on-uninspectable", text(&name)));
    }
    node
}

fn write_crs(node: &mut KdlNode, crs: &Crs) {
    write_mode(node, crs.mode);
    push_child(node, leaf("max-bytes", int(crs.max_bytes)));
    push_child(node, leaf("max-inspect-time", text(&crs.max_inspect_time)));
    push_child(node, write_body_failure("on-incomplete", crs.on_incomplete));
    if crs.inspect_responses {
        let mut flag = KdlNode::new("inspect-responses");
        flag.push(KdlEntry::new(KdlValue::Bool(true)));
        push_child(node, flag);
    }
    for (name, level) in [
        ("detection-level", crs.detection_level),
        ("blocking-level", crs.blocking_level),
    ] {
        if level != 1 {
            push_child(node, leaf(name, int(level)));
        }
    }
}

fn write_body(body: &Body) -> KdlNode {
    let mut node = KdlNode::new("body");
    prop_text(&mut node, "content-type", &body.content_type);
    push_child(&mut node, leaf("max-bytes", int(body.max_bytes)));
    if let Some(keys) = body.max_keys {
        push_child(&mut node, leaf("max-keys", int(keys)));
    }
    if let Some(depth) = body.max_depth {
        push_child(&mut node, leaf("max-depth", int(depth)));
    }
    push_child(
        &mut node,
        leaf("max-inspect-time", text(&body.max_inspect_time)),
    );
    push_child(
        &mut node,
        write_body_failure("on-oversize", body.on_oversize),
    );
    push_child(
        &mut node,
        write_body_failure("on-unparseable", body.on_unparseable),
    );
    if let Some(schema) = &body.schema {
        push_child(&mut node, leaf("schema", text(schema)));
    }
    node
}

fn write_body_failure(name: &str, failure: BodyFailure) -> KdlNode {
    match failure {
        BodyFailure::Pass => leaf(name, text("pass")),
        BodyFailure::Block { status } => {
            let mut node = leaf(name, text("block"));
            prop(&mut node, "status", KdlValue::Integer(i128::from(status)));
            node
        }
    }
}

fn write_mode(node: &mut KdlNode, mode: Mode) {
    if mode == Mode::Shadow {
        prop_text(node, "mode", "shadow");
    }
}

fn write_rule(rule: &Rule) -> KdlNode {
    let mut node = leaf("rule", text(&rule.id));
    write_mode(&mut node, rule.mode);
    push_child(&mut node, write_when(&rule.when));
    push_child(&mut node, write_action(&rule.action));
    node
}

fn write_when(condition: &Condition) -> KdlNode {
    let mut node = KdlNode::new("when");
    match condition {
        // Two or more children directly under `when` mean "all of them".
        Condition::All(children) if children.len() >= 2 => {
            for child in children {
                push_child(&mut node, write_condition(child));
            }
        }
        other => push_child(&mut node, write_condition(other)),
    }
    node
}

fn write_condition(condition: &Condition) -> KdlNode {
    match condition {
        Condition::All(children) => group("all", children),
        Condition::Any(children) => group("any", children),
        Condition::Not(child) => {
            let mut node = KdlNode::new("not");
            push_child(&mut node, write_condition(child));
            node
        }
        Condition::Ip(cidrs) => list("ip", cidrs),
        Condition::Country(codes) => list("country", codes),
        Condition::Asn(numbers) => {
            let mut node = KdlNode::new("asn");
            for value in numbers {
                node.push(int(*value));
            }
            node
        }
        Condition::Host(matcher) => {
            let mut node = KdlNode::new("host");
            write_str_match(&mut node, matcher);
            node
        }
        Condition::Path(matcher) => {
            let mut node = KdlNode::new("path");
            write_str_match(&mut node, matcher);
            node
        }
        Condition::Method(methods) => list("method", methods),
        Condition::Header { name, matcher } => {
            let mut node = leaf("header", text(name));
            write_value_match(&mut node, matcher);
            node
        }
        Condition::Query { name, matcher } => {
            let mut node = leaf("query", text(name));
            write_value_match(&mut node, matcher);
            node
        }
        Condition::Json { pointer, matcher } => {
            let mut node = leaf("json", text(pointer));
            match matcher {
                JsonMatch::Absent => prop(&mut node, "absent", KdlValue::Bool(true)),
                JsonMatch::Present => prop(&mut node, "present", KdlValue::Bool(true)),
                JsonMatch::Gt(value) => prop(&mut node, "gt", number(*value)),
                JsonMatch::Lt(value) => prop(&mut node, "lt", number(*value)),
                JsonMatch::Exact(value) => prop_text(&mut node, "exact", value),
                JsonMatch::Prefix(value) => prop_text(&mut node, "prefix", value),
                JsonMatch::Suffix(value) => prop_text(&mut node, "suffix", value),
                JsonMatch::Contains(value) => prop_text(&mut node, "contains", value),
                JsonMatch::Regex(value) => prop_text(&mut node, "regex", value),
                JsonMatch::In(values) => {
                    let mut allowed = KdlNode::new("in");
                    for value in values {
                        allowed.push(KdlEntry::new(match value {
                            Scalar::Bool(value) => KdlValue::Bool(*value),
                            Scalar::Number(value) => number(*value),
                            Scalar::String(value) => KdlValue::String(value.clone()),
                        }));
                    }
                    push_child(&mut node, allowed);
                }
            }
            node
        }
        Condition::JsonKeyAnywhere(keys) => list("json-key-anywhere", keys),
        Condition::AddressList(name) => {
            let mut node = KdlNode::new("address");
            prop_text(&mut node, "in-list", name);
            node
        }
        Condition::Bot(signal) => leaf("bot", text(signal)),
        Condition::SsrfTarget(source) => {
            let mut node = KdlNode::new("ssrf-target");
            match source {
                SsrfSource::Query(name) => prop_text(&mut node, "query", name),
                SsrfSource::Json(pointer) => prop_text(&mut node, "json", pointer),
                SsrfSource::Form(name) => prop_text(&mut node, "form", name),
            }
            node
        }
    }
}

fn group(name: &str, children: &[Condition]) -> KdlNode {
    let mut node = KdlNode::new(name);
    node.ensure_children();
    for child in children {
        push_child(&mut node, write_condition(child));
    }
    node
}

fn write_str_match(node: &mut KdlNode, matcher: &StrMatch) {
    let (key, value) = match matcher {
        StrMatch::Exact(value) => ("exact", value),
        StrMatch::Prefix(value) => ("prefix", value),
        StrMatch::Suffix(value) => ("suffix", value),
        StrMatch::Contains(value) => ("contains", value),
        StrMatch::Regex(value) => ("regex", value),
    };
    prop_text(node, key, value);
}

fn write_value_match(node: &mut KdlNode, matcher: &ValueMatch) {
    match matcher {
        ValueMatch::Absent => prop(node, "absent", KdlValue::Bool(true)),
        ValueMatch::Present => prop(node, "present", KdlValue::Bool(true)),
        ValueMatch::Exact(value) => prop_text(node, "exact", value),
        ValueMatch::Prefix(value) => prop_text(node, "prefix", value),
        ValueMatch::Suffix(value) => prop_text(node, "suffix", value),
        ValueMatch::Contains(value) => prop_text(node, "contains", value),
        ValueMatch::Regex(value) => prop_text(node, "regex", value),
    }
}

fn write_action(action: &Action) -> KdlNode {
    let mut node = leaf(
        "action",
        text(match action.kind {
            ActionKind::Block => "block",
            ActionKind::Respond => "respond",
            ActionKind::Divert => "divert",
        }),
    );
    if let Some(status) = action.status {
        prop(&mut node, "status", KdlValue::Integer(i128::from(status)));
    }
    if let Some(body) = &action.body {
        prop_text(&mut node, "body", body);
    }
    if let Some(to) = &action.to {
        prop_text(&mut node, "to", to);
    }
    if let Some(strip) = action.strip_credentials {
        prop(&mut node, "strip-credentials", KdlValue::Bool(strip));
    }
    prop_text(&mut node, "reason", &action.reason);
    node
}

fn write_rate_limit(limit: &RateLimit) -> KdlNode {
    let mut node = leaf("rate-limit", text(&limit.id));
    write_mode(&mut node, limit.mode);
    if let Some(when) = &limit.when {
        push_child(&mut node, write_when(when));
    }
    for part in &limit.key {
        let key = match part {
            KeyPart::ClientIp => leaf("key", text("client-ip")),
            KeyPart::ClientPrefix { v4, v6 } => {
                let mut key = leaf("key", text("client-prefix"));
                prop(&mut key, "v4", KdlValue::Integer(i128::from(*v4)));
                prop(&mut key, "v6", KdlValue::Integer(i128::from(*v6)));
                key
            }
            KeyPart::Host => leaf("key", text("host")),
            KeyPart::Method => leaf("key", text("method")),
            KeyPart::JwtSubject => leaf("key", text("jwt-subject")),
            KeyPart::Header(name) => {
                let mut key = leaf("key", text("header"));
                key.push(text(name));
                key
            }
            KeyPart::Json {
                pointer,
                lowercase,
                hash,
            } => {
                let mut key = leaf("key", text("json"));
                key.push(text(pointer));
                if *lowercase {
                    prop(&mut key, "lowercase", KdlValue::Bool(true));
                }
                if *hash {
                    prop(&mut key, "hash", KdlValue::Bool(true));
                }
                key
            }
        };
        push_child(&mut node, key);
    }
    let mut rate = leaf("limit", int(limit.limit));
    prop_text(&mut rate, "per", &limit.per);
    prop(
        &mut rate,
        "burst",
        KdlValue::Integer(i128::from(limit.burst)),
    );
    push_child(&mut node, rate);
    push_child(
        &mut node,
        leaf(
            "scope",
            text(match limit.scope {
                LimitScope::Local => "local",
                LimitScope::Global => "global",
            }),
        ),
    );
    push_child(
        &mut node,
        leaf(
            "on-store-error",
            text(match limit.on_store_error {
                StoreErrorPolicy::Local => "local",
                StoreErrorPolicy::LocalFull => "local-full",
            }),
        ),
    );
    push_child(&mut node, write_action(&limit.action));
    node
}

fn write_exception(exception: &Exception) -> KdlNode {
    let mut node = leaf("exception", text(&exception.id));
    prop_text(&mut node, "expires", &exception.expires);
    prop_text(&mut node, "owner", &exception.owner);
    push_child(&mut node, leaf("rule", text(&exception.rule)));
    push_child(&mut node, write_when(&exception.when));
    node
}

fn write_test(test: &TestCase) -> KdlNode {
    let mut node = leaf("test", text(&test.name));
    let request = &test.request;
    let mut req = KdlNode::new("request");
    prop_text(&mut req, "method", &request.method);
    if let Some(host) = &request.host {
        prop_text(&mut req, "host", host);
    }
    prop_text(&mut req, "path", &request.path);
    if let Some(ip) = &request.ip {
        prop_text(&mut req, "ip", ip);
    }
    if let Some(country) = &request.country {
        prop_text(&mut req, "country", country);
    }
    if let Some(asn) = request.asn {
        prop(&mut req, "asn", KdlValue::Integer(i128::from(asn)));
    }
    if let Some(body) = &request.body {
        prop_text(&mut req, "body", body);
    }
    for (name, value) in &request.headers {
        let mut header = leaf("header", text(name));
        header.push(text(value));
        push_child(&mut req, header);
    }
    push_child(&mut node, req);

    let mut expect = leaf(
        "expect",
        text(match test.expect.action {
            ExpectAction::Allow => "allow",
            ExpectAction::Block => "block",
            ExpectAction::Respond => "respond",
            ExpectAction::Divert => "divert",
        }),
    );
    if let Some(reason) = &test.expect.reason {
        prop_text(&mut expect, "reason", reason);
    }
    push_child(&mut node, expect);
    node
}

// ---------------------------------------------------------------------------
// Reading
// ---------------------------------------------------------------------------

type Res<T> = Result<T, ConfigError>;

fn make_error(input: &str, offset: Option<usize>, message: String) -> ConfigError {
    let position = offset.map(|offset| {
        let offset = offset.min(input.len());
        let before = &input.as_bytes()[..offset];
        let line = before.iter().filter(|byte| **byte == b'\n').count() + 1;
        let start = before
            .iter()
            .rposition(|byte| *byte == b'\n')
            .map_or(0, |position| position + 1);
        let column = String::from_utf8_lossy(&before[start..]).chars().count() + 1;
        (
            u32::try_from(line).unwrap_or(u32::MAX),
            u32::try_from(column).unwrap_or(u32::MAX),
        )
    });
    ConfigError::Invalid {
        message,
        line: position.map(|(line, _)| line),
        column: position.map(|(_, column)| column),
    }
}

struct Reader<'a> {
    input: &'a str,
}

/// The validated arguments and properties of one node.
struct Entries<'n> {
    args: Vec<&'n KdlEntry>,
    props: Vec<(&'n str, &'n KdlEntry)>,
}

impl<'n> Entries<'n> {
    fn prop(&self, name: &str) -> Option<&'n KdlEntry> {
        (self.props.iter().find(|(key, _)| *key == name)).map(|(_, entry)| *entry)
    }
}

impl Reader<'_> {
    /// The property `name`, which the node must have.
    fn need<'n>(&self, node: &KdlNode, entries: &Entries<'n>, name: &str) -> Res<&'n KdlEntry> {
        self.require(entries.prop(name), node, name)
    }

    /// The name of a variant without data, as JSON and TOML spell it.
    fn variant<T: serde::de::DeserializeOwned>(&self, entry: &KdlEntry, what: &str) -> Res<T> {
        let name = self.string(entry)?;
        serde_json::from_value(serde_json::Value::String(name.clone()))
            .or_else(|_| self.at_entry(entry, format!("unknown {what} \"{name}\"")))
    }

    /// A node with exactly one variant name and nothing else.
    fn single_variant<T: serde::de::DeserializeOwned>(&self, node: &KdlNode) -> Res<T> {
        let entries = self.entries(node, 1, 1, &[])?;
        self.no_children(node)?;
        self.variant(entries.args[0], node.name().value())
    }

    fn behavior(&self, node: &KdlNode) -> Res<Behavior> {
        self.entries(node, 0, 0, &[])?;
        let (mut mode, mut on_store_error, mut on_error) = (None, None, None);
        let (mut signals, mut scores) = (Vec::new(), Vec::new());
        let mut entities = Vec::new();
        let mut order = None;
        let mut scope = None;
        let mut given = None;
        let mut shapes = None;
        let mut prompts = None;
        for child in self.children(node)? {
            match child.name().value() {
                "mode" => {
                    let value = self.single_variant(child)?;
                    self.set_once(&mut mode, child, value)?;
                }
                "scope" => {
                    let value = self.single_variant(child)?;
                    self.set_once(&mut scope, child, value)?;
                }
                "given" => {
                    let value = self.behavior_given(child)?;
                    self.set_once(&mut given, child, value)?;
                }
                "shapes" => {
                    let value = self.behavior_shapes(child)?;
                    self.set_once(&mut shapes, child, value)?;
                }
                "prompts" => {
                    let value = self.behavior_prompts(child)?;
                    self.set_once(&mut prompts, child, value)?;
                }
                "entity" => {
                    let entries = self.entries(child, 1, 1, &["factor"])?;
                    self.no_children(child)?;
                    let factor = entries.prop("factor").map(|e| self.integer(e));
                    entities.push(BehaviorEntity {
                        kind: self.variant(entries.args[0], "entity")?,
                        factor: factor.transpose()?,
                    });
                }
                "on-store-error" => {
                    let value = self.single_variant(child)?;
                    self.set_once(&mut on_store_error, child, value)?;
                }
                "on-error" => {
                    let value = self.single_variant(child)?;
                    self.set_once(&mut on_error, child, value)?;
                }
                "signal" => signals.push(self.behavior_signal(child)?),
                "score" => scores.push(self.behavior_score(child)?),
                "order" => {
                    let value = self.behavior_order(child)?;
                    self.set_once(&mut order, child, value)?;
                }
                _ => return self.unknown(child, "behavior"),
            }
        }
        Ok(Behavior {
            mode,
            on_store_error: on_store_error.unwrap_or_default(),
            on_error: on_error.unwrap_or_default(),
            entities,
            scope: scope.unwrap_or_default(),
            signals,
            scores,
            order,
            given,
            shapes,
            prompts,
        })
    }

    /// The `prompts` node: how long a prompt is remembered, how
    /// many changed copies of one are a sign, the two budgets and their
    /// window, what happens to a client over one and to an answer with a
    /// mark, and with `holder` what tells one client from another and with
    /// `marks` the texts that no answer may carry.
    fn behavior_prompts(&self, node: &KdlNode) -> Res<BehaviorPrompts> {
        let known = [
            "keep", "tries", "window", "asked", "answered", "over", "leak",
        ];
        let entries = self.entries(node, 0, 0, &known)?;
        let keep = (entries.prop("keep").map(|e| self.string(e))).transpose()?;
        let tries = (entries.prop("tries").map(|e| self.integer(e))).transpose()?;
        let window = (entries.prop("window").map(|e| self.string(e))).transpose()?;
        let asked = (entries.prop("asked").map(|e| self.integer(e))).transpose()?;
        let answered = (entries.prop("answered").map(|e| self.integer(e))).transpose()?;
        let over = (entries.prop("over").map(|e| self.variant(e, "over"))).transpose()?;
        let leak = (entries.prop("leak").map(|e| self.variant(e, "leak"))).transpose()?;
        let (mut holder, mut marks) = (None, None);
        for child in node.children().map_or(&[][..], KdlDocument::nodes) {
            match child.name().value() {
                "holder" => {
                    let entries = self.entries(child, 0, 0, &["cookie", "header"])?;
                    self.no_children(child)?;
                    let value = BehaviorHolder {
                        cookie: (entries.prop("cookie").map(|e| self.string(e))).transpose()?,
                        header: (entries.prop("header").map(|e| self.string(e))).transpose()?,
                    };
                    self.set_once(&mut holder, child, value)?;
                }
                "marks" => {
                    let entries = self.entries(child, 1, usize::MAX, &[])?;
                    self.no_children(child)?;
                    let texts = entries.args.iter().map(|e| self.string(e));
                    let value = texts.collect::<Res<Vec<String>>>()?;
                    self.set_once(&mut marks, child, value)?;
                }
                _ => return self.unknown(child, "prompts"),
            }
        }
        Ok(BehaviorPrompts {
            keep,
            tries,
            window,
            asked,
            answered,
            over,
            leak,
            holder,
            marks: marks.unwrap_or_default(),
        })
    }

    /// The `shapes` node: how long a shape is remembered, when
    /// one is rare, the header of an ingress, and with `holder` what a
    /// session is and with `listed` the shapes that the policy knows.
    fn behavior_shapes(&self, node: &KdlNode) -> Res<BehaviorShapes> {
        let entries = self.entries(node, 0, 0, &["keep", "many", "share", "header"])?;
        let keep = (entries.prop("keep").map(|e| self.string(e))).transpose()?;
        let many = (entries.prop("many").map(|e| self.integer(e))).transpose()?;
        let share = (entries.prop("share").map(|e| self.integer(e))).transpose()?;
        let header = (entries.prop("header").map(|e| self.string(e))).transpose()?;
        let (mut holder, mut listed) = (None, None);
        for child in node.children().map_or(&[][..], KdlDocument::nodes) {
            match child.name().value() {
                "holder" => {
                    let entries = self.entries(child, 0, 0, &["cookie", "header"])?;
                    self.no_children(child)?;
                    let value = BehaviorHolder {
                        cookie: (entries.prop("cookie").map(|e| self.string(e))).transpose()?,
                        header: (entries.prop("header").map(|e| self.string(e))).transpose()?,
                    };
                    self.set_once(&mut holder, child, value)?;
                }
                "listed" => {
                    let entries = self.entries(child, 1, usize::MAX, &[])?;
                    self.no_children(child)?;
                    let texts = entries.args.iter().map(|e| self.string(e));
                    let value = texts.collect::<Res<Vec<String>>>()?;
                    self.set_once(&mut listed, child, value)?;
                }
                _ => return self.unknown(child, "shapes"),
            }
        }
        Ok(BehaviorShapes {
            keep,
            many,
            share,
            header,
            holder,
            listed: listed.unwrap_or_default(),
        })
    }

    /// The `given` node: how long and how much the proxy
    /// remembers, and with `holder` what tells one client from another.
    fn behavior_given(&self, node: &KdlNode) -> Res<BehaviorGiven> {
        let entries = self.entries(node, 0, 0, &["keep", "memory", "max-bytes"])?;
        let keep = (entries.prop("keep").map(|e| self.string(e))).transpose()?;
        let memory = (entries.prop("memory").map(|e| self.integer(e))).transpose()?;
        let max_bytes = (entries.prop("max-bytes").map(|e| self.integer(e))).transpose()?;
        let mut holder = None;
        for child in node.children().map_or(&[][..], KdlDocument::nodes) {
            if child.name().value() != "holder" {
                return self.unknown(child, "given");
            }
            let entries = self.entries(child, 0, 0, &["cookie", "header"])?;
            self.no_children(child)?;
            let value = BehaviorHolder {
                cookie: (entries.prop("cookie").map(|e| self.string(e))).transpose()?,
                header: (entries.prop("header").map(|e| self.string(e))).transpose()?,
            };
            self.set_once(&mut holder, child, value)?;
        }
        Ok(BehaviorGiven {
            keep,
            memory,
            max_bytes,
            holder,
        })
    }

    /// The `order` node: `first` with the routes that a visit starts with,
    /// and one `after` for each route with the routes that follow it.
    fn behavior_order(&self, node: &KdlNode) -> Res<BehaviorOrder> {
        let entries = self.entries(node, 0, 0, &["gap"])?;
        let gap = (entries.prop("gap").map(|e| self.string(e))).transpose()?;
        let (mut first, mut after) = (Vec::new(), Vec::new());
        for child in self.children(node)? {
            match child.name().value() {
                "first" => {
                    let entries = self.entries(child, 1, usize::MAX, &[])?;
                    self.no_children(child)?;
                    first.extend(self.strings(&entries.args)?);
                }
                "after" => {
                    let entries = self.entries(child, 1, usize::MAX, &[])?;
                    self.no_children(child)?;
                    let mut routes = self.strings(&entries.args)?.into_iter();
                    after.push(BehaviorOrderStep {
                        route: routes.next().unwrap_or_default(),
                        next: routes.collect(),
                    });
                }
                _ => return self.unknown(child, "order"),
            }
        }
        Ok(BehaviorOrder { gap, first, after })
    }

    fn behavior_signal(&self, node: &KdlNode) -> Res<BehaviorSignal> {
        let props = ["window", "min-samples", "distinct", "weight"];
        let entries = self.entries(node, 1, 1, &props)?;
        self.no_children(node)?;
        let number = |name: &str| entries.prop(name).map(|e| self.integer(e)).transpose();
        Ok(BehaviorSignal {
            id: self.variant(entries.args[0], "signal")?,
            window: (entries.prop("window").map(|e| self.string(e))).transpose()?,
            min_samples: number("min-samples")?,
            distinct: number("distinct")?,
            weight: self.integer(self.need(node, &entries, "weight")?)?,
        })
    }

    fn behavior_score(&self, node: &KdlNode) -> Res<BehaviorScore> {
        let entries = self.entries(node, 1, 1, &["half-life"])?;
        let mut stages = Vec::new();
        for child in node.children().map_or(&[][..], KdlDocument::nodes) {
            if child.name().value() != "stage" {
                return self.unknown(child, "score");
            }
            let props = self.entries(child, 0, 0, &["enter", "leave"])?;
            let mut action = None;
            for leaf in self.children(child)? {
                if leaf.name().value() != "action" {
                    return self.unknown(leaf, "stage");
                }
                let entries = self.entries(leaf, 1, 1, &["reason"])?;
                self.no_children(leaf)?;
                let value = BehaviorAction {
                    kind: self.variant(entries.args[0], "behavior action")?,
                    reason: self.string(self.need(leaf, &entries, "reason")?)?,
                };
                self.set_once(&mut action, leaf, value)?;
            }
            stages.push(BehaviorStage {
                enter: self.integer(self.need(child, &props, "enter")?)?,
                leave: self.integer(self.need(child, &props, "leave")?)?,
                action: self.require(action, child, "action")?,
            });
        }
        Ok(BehaviorScore {
            id: self.variant(entries.args[0], "score")?,
            half_life: (entries.prop("half-life").map(|e| self.string(e))).transpose()?,
            stages,
        })
    }

    fn route_behavior(&self, node: &KdlNode) -> Res<RouteBehavior> {
        let entries = self.entries(node, 0, 0, &["role"])?;
        let role = entries.prop("role").map(|e| self.variant(e, "role"));
        let (mut account, mut failure_status, mut id) = (None, None, None);
        let mut gives = Vec::new();
        let (mut prompt, mut answer) = (Vec::new(), Vec::new());
        for child in node.children().map_or(&[][..], KdlDocument::nodes) {
            match child.name().value() {
                name @ ("prompt" | "answer") => {
                    let entries = self.entries(child, 0, 0, &["json"])?;
                    self.no_children(child)?;
                    let place = BehaviorText {
                        json: self.string(self.need(child, &entries, "json")?)?,
                    };
                    match name {
                        "prompt" => prompt.push(place),
                        _ => answer.push(place),
                    }
                }
                "id" => {
                    let entries = self.entries(child, 0, 0, &["segment", "query", "kind"])?;
                    self.no_children(child)?;
                    let segment = entries.prop("segment").map(|e| self.integer(e));
                    let query = entries.prop("query").map(|e| self.string(e));
                    let kind = entries.prop("kind").map(|e| self.string(e));
                    let value = BehaviorObjectId {
                        segment: segment.transpose()?,
                        query: query.transpose()?,
                        kind: kind.transpose()?,
                    };
                    self.set_once(&mut id, child, value)?;
                }
                "gives" => {
                    let entries = self.entries(child, 1, 1, &["json"])?;
                    self.no_children(child)?;
                    gives.push(BehaviorGives {
                        kind: self.string(entries.args[0])?,
                        json: self.string(self.need(child, &entries, "json")?)?,
                    });
                }
                "account" => {
                    let entries = self.entries(child, 0, 0, &["json", "lowercase"])?;
                    self.no_children(child)?;
                    let lowercase = entries.prop("lowercase").map(|e| self.boolean(e));
                    let value = BehaviorAccount {
                        json: self.string(self.need(child, &entries, "json")?)?,
                        lowercase: lowercase.transpose()?.unwrap_or(false),
                    };
                    self.set_once(&mut account, child, value)?;
                }
                "failure-status" => {
                    let entries = self.entries(child, 1, usize::MAX, &[])?;
                    self.no_children(child)?;
                    let value: Res<Vec<u16>> =
                        entries.args.iter().map(|e| self.integer(e)).collect();
                    self.set_once(&mut failure_status, child, value?)?;
                }
                _ => return self.unknown(child, "behavior"),
            }
        }
        Ok(RouteBehavior {
            role: role.transpose()?.unwrap_or_default(),
            account,
            failure_status: failure_status.unwrap_or_default(),
            id,
            gives,
            prompt,
            answer,
        })
    }

    /// A `flow` block. The compiler checks every bound and that
    /// the steps and routes exist: this reads the shape and nothing else.
    fn flow(&self, node: &KdlNode) -> Res<Flow> {
        let entries = self.entries(node, 1, 1, &[])?;
        let id = self.string(entries.args[0])?;
        let (mut mode, mut bind, mut carrier) = (None, None, None);
        let (mut expires, mut reject) = (None, None);
        let (mut strikes, mut decoy) = (None, None);
        let (mut scope, mut on_store_error, mut budget) = (None, None, None);
        let mut guards = Vec::new();
        let mut pin = Vec::new();
        let mut steps = Vec::new();
        for child in self.children(node)? {
            match child.name().value() {
                "mode" => {
                    let value = self.single_variant(child)?;
                    self.set_once(&mut mode, child, value)?;
                }
                "bind" => {
                    let value = self.single_variant(child)?;
                    self.set_once(&mut bind, child, value)?;
                }
                "carrier" => {
                    let value = self.single_variant(child)?;
                    self.set_once(&mut carrier, child, value)?;
                }
                "expires" => {
                    let value = self.single_string(child)?;
                    self.set_once(&mut expires, child, value)?;
                }
                "reject" => {
                    let entries = self.entries(child, 0, 0, &["status"])?;
                    self.no_children(child)?;
                    let value = FlowReject {
                        status: self.integer(self.need(child, &entries, "status")?)?,
                    };
                    self.set_once(&mut reject, child, value)?;
                }
                "pin" => pin.push(self.key_part(child)?),
                "strikes" => {
                    let entries = self.entries(child, 1, 1, &[])?;
                    self.no_children(child)?;
                    let value = self.integer::<u8>(entries.args[0])?;
                    self.set_once(&mut strikes, child, value)?;
                }
                "decoy" => {
                    let value = self.single_string(child)?;
                    self.set_once(&mut decoy, child, value)?;
                }
                "scope" => {
                    let value = self.single_variant(child)?;
                    self.set_once(&mut scope, child, value)?;
                }
                "on-store-error" => {
                    let value = self.single_variant(child)?;
                    self.set_once(&mut on_store_error, child, value)?;
                }
                "budget" => {
                    let entries = self.entries(child, 1, 1, &[])?;
                    self.no_children(child)?;
                    let value = self.integer::<u16>(entries.args[0])?;
                    self.set_once(&mut budget, child, value)?;
                }
                "guard" => guards.push(self.flow_guard(child)?),
                "step" => steps.push(self.flow_step(child)?),
                _ => return self.unknown(child, "flow"),
            }
        }
        Ok(Flow {
            id,
            mode: self.require(mode, node, "mode")?,
            bind: bind.unwrap_or_default(),
            carrier: carrier.unwrap_or_default(),
            expires: self.require(expires, node, "expires")?,
            reject,
            pin,
            strikes,
            decoy,
            scope: scope.unwrap_or_default(),
            on_store_error,
            budget,
            guards,
            steps,
        })
    }

    /// A `guard` of a flow: the prefix, an optional host and the
    /// routes that stay open, in `open` lines.
    fn flow_guard(&self, node: &KdlNode) -> Res<FlowGuard> {
        let entries = self.entries(node, 0, 0, &["path-prefix", "host"])?;
        let path_prefix = self.string(self.need(node, &entries, "path-prefix")?)?;
        let host = entries.props.iter().find(|(key, _)| *key == "host");
        let host = host.map(|(_, entry)| self.string(entry)).transpose()?;
        let mut open = Vec::new();
        for child in node.children().map_or(&[][..], KdlDocument::nodes) {
            match child.name().value() {
                "open" => open.extend(self.string_list(child)?),
                _ => return self.unknown(child, "guard"),
            }
        }
        Ok(FlowGuard {
            path_prefix,
            host,
            open,
        })
    }

    fn flow_step(&self, node: &KdlNode) -> Res<FlowStep> {
        let entries = self.entries(node, 1, 1, &["route"])?;
        let id = self.string(entries.args[0])?;
        let route = self.string(self.need(node, &entries, "route")?)?;
        let (mut once, mut end, mut success, mut at) = (None, None, None, None);
        let mut gap = None;
        let mut tries = None;
        let mut values = Vec::new();
        let mut after = Vec::new();
        for child in node.children().map_or(&[][..], KdlDocument::nodes) {
            match child.name().value() {
                "after" => after.push(self.string_list(child)?),
                "once" => {
                    self.entries(child, 0, 0, &[])?;
                    self.no_children(child)?;
                    self.set_once(&mut once, child, true)?;
                }
                "end" => {
                    self.entries(child, 0, 0, &[])?;
                    self.no_children(child)?;
                    self.set_once(&mut end, child, true)?;
                }
                "success" => {
                    let entries = self.entries(child, 1, usize::MAX, &[])?;
                    self.no_children(child)?;
                    let value: Res<Vec<u16>> =
                        entries.args.iter().map(|e| self.integer(e)).collect();
                    self.set_once(&mut success, child, value?)?;
                }
                "at" => {
                    let entries = self.entries(child, 2, 2, &[])?;
                    self.no_children(child)?;
                    let value = [
                        self.integer::<u16>(entries.args[0])?,
                        self.integer::<u16>(entries.args[1])?,
                    ];
                    self.set_once(&mut at, child, value)?;
                }
                "gap" => {
                    let entries = self.entries(child, 0, 0, &["min", "max"])?;
                    self.no_children(child)?;
                    let text = |name: &str| -> Res<Option<String>> {
                        let found = entries.props.iter().find(|(key, _)| *key == name);
                        found.map(|(_, entry)| self.string(entry)).transpose()
                    };
                    let value = FlowGap {
                        min: text("min")?,
                        max: text("max")?,
                    };
                    self.set_once(&mut gap, child, value)?;
                }
                "value" => {
                    let entries = self.entries(child, 1, 1, &["header", "json"])?;
                    self.no_children(child)?;
                    let text = |name: &str| -> Res<Option<String>> {
                        let found = entries.props.iter().find(|(key, _)| *key == name);
                        found.map(|(_, entry)| self.string(entry)).transpose()
                    };
                    values.push(FlowValue {
                        name: self.string(entries.args[0])?,
                        header: text("header")?,
                        json: text("json")?,
                    });
                }
                "tries" => {
                    let entries = self.entries(child, 1, 1, &[])?;
                    self.no_children(child)?;
                    let value = self.integer::<u8>(entries.args[0])?;
                    self.set_once(&mut tries, child, value)?;
                }
                _ => return self.unknown(child, "step"),
            }
        }
        Ok(FlowStep {
            id,
            route,
            after,
            once: once.unwrap_or(false),
            end: end.unwrap_or(false),
            success: success.unwrap_or_default(),
            at,
            gap,
            values,
            tries,
        })
    }

    fn at_node<T>(&self, node: &KdlNode, message: impl Into<String>) -> Res<T> {
        Err(make_error(
            self.input,
            Some(node.span().offset()),
            message.into(),
        ))
    }

    fn at_entry<T>(&self, entry: &KdlEntry, message: impl Into<String>) -> Res<T> {
        Err(make_error(
            self.input,
            Some(entry.span().offset()),
            message.into(),
        ))
    }

    /// Splits a node into arguments and properties and rejects anything unexpected.
    fn entries<'n>(
        &self,
        node: &'n KdlNode,
        min_args: usize,
        max_args: usize,
        allowed_props: &[&str],
    ) -> Res<Entries<'n>> {
        let name = node.name().value();
        if node.ty().is_some() {
            return self.at_node(node, format!("`{name}` must not have a type annotation"));
        }
        let mut args = Vec::new();
        let mut props: Vec<(&str, &KdlEntry)> = Vec::new();
        for entry in node.entries() {
            if entry.ty().is_some() {
                return self.at_entry(entry, "type annotations are not supported");
            }
            match entry.name() {
                None => args.push(entry),
                Some(key) => {
                    let key = key.value();
                    if !allowed_props.contains(&key) {
                        return self
                            .at_entry(entry, format!("unknown property `{key}` on `{name}`"));
                    }
                    if props.iter().any(|(seen, _)| *seen == key) {
                        return self
                            .at_entry(entry, format!("property `{key}` is set more than once"));
                    }
                    props.push((key, entry));
                }
            }
        }
        if args.len() < min_args || args.len() > max_args {
            let expected = if min_args == max_args {
                format!("{min_args}")
            } else if max_args == usize::MAX {
                format!("at least {min_args}")
            } else {
                format!("{min_args} to {max_args}")
            };
            return self.at_node(
                node,
                format!(
                    "`{name}` takes {expected} argument(s), found {}",
                    args.len()
                ),
            );
        }
        Ok(Entries { args, props })
    }

    fn no_children(&self, node: &KdlNode) -> Res<()> {
        match node.children() {
            Some(_) => self.at_node(
                node,
                format!("`{}` must not have a block", node.name().value()),
            ),
            None => Ok(()),
        }
    }

    fn children<'n>(&self, node: &'n KdlNode) -> Res<&'n [KdlNode]> {
        match node.children() {
            Some(document) => Ok(document.nodes()),
            None => self.at_node(node, format!("`{}` needs a block", node.name().value())),
        }
    }

    fn string(&self, entry: &KdlEntry) -> Res<String> {
        match entry.value() {
            KdlValue::String(value) => Ok(value.clone()),
            _ => self.at_entry(entry, "expected a string"),
        }
    }

    fn boolean(&self, entry: &KdlEntry) -> Res<bool> {
        match entry.value() {
            KdlValue::Bool(value) => Ok(*value),
            _ => self.at_entry(entry, "expected #true or #false"),
        }
    }

    fn integer<T: TryFrom<i128>>(&self, entry: &KdlEntry) -> Res<T> {
        match entry.value() {
            KdlValue::Integer(value) => match T::try_from(*value) {
                Ok(value) => Ok(value),
                Err(_) => self.at_entry(entry, format!("number {value} is out of range")),
            },
            _ => self.at_entry(entry, "expected an integer"),
        }
    }

    fn float(&self, entry: &KdlEntry) -> Res<f64> {
        match entry.value() {
            KdlValue::Integer(value) => Ok(*value as f64),
            KdlValue::Float(value) if value.is_finite() => Ok(*value),
            _ => self.at_entry(entry, "expected a finite number"),
        }
    }

    fn strings(&self, entries: &[&KdlEntry]) -> Res<Vec<String>> {
        entries.iter().map(|entry| self.string(entry)).collect()
    }

    /// A node with exactly one string argument and nothing else.
    fn single_string(&self, node: &KdlNode) -> Res<String> {
        let entries = self.entries(node, 1, 1, &[])?;
        self.no_children(node)?;
        self.string(entries.args[0])
    }

    /// A node with one or more string arguments and nothing else.
    fn string_list(&self, node: &KdlNode) -> Res<Vec<String>> {
        let entries = self.entries(node, 1, usize::MAX, &[])?;
        self.no_children(node)?;
        self.strings(&entries.args)
    }

    fn set_once<T>(&self, slot: &mut Option<T>, node: &KdlNode, value: T) -> Res<()> {
        if slot.is_some() {
            return self.at_node(
                node,
                format!("`{}` is set more than once", node.name().value()),
            );
        }
        *slot = Some(value);
        Ok(())
    }

    fn require<T>(&self, slot: Option<T>, parent: &KdlNode, name: &str) -> Res<T> {
        match slot {
            Some(value) => Ok(value),
            None => self.at_node(
                parent,
                format!("`{}` is missing `{name}`", parent.name().value()),
            ),
        }
    }

    fn unknown<T>(&self, node: &KdlNode, parent: &str) -> Res<T> {
        self.at_node(
            node,
            format!("unknown node `{}` in `{parent}`", node.name().value()),
        )
    }

    fn policy(&self, document: &KdlDocument) -> Res<Policy> {
        let mut policy = Policy::default();
        let mut version = None;
        let mut trust_seen = false;
        let mut packs_seen = false;
        for node in document.nodes() {
            match node.name().value() {
                "schema-version" => {
                    let entries = self.entries(node, 1, 1, &[])?;
                    self.no_children(node)?;
                    let value = self.integer::<u32>(entries.args[0])?;
                    self.set_once(&mut version, node, value)?;
                }
                "cidr-list" => {
                    let entries = self.entries(node, 2, usize::MAX, &[])?;
                    self.no_children(node)?;
                    policy.cidr_lists.push(CidrList {
                        id: self.string(entries.args[0])?,
                        networks: self.strings(&entries.args[1..])?,
                    });
                }
                "trust" => {
                    if trust_seen {
                        return self.at_node(node, "`trust` is set more than once");
                    }
                    trust_seen = true;
                    self.entries(node, 0, 0, &[])?;
                    for child in self.children(node)? {
                        match child.name().value() {
                            "ingress" => policy.trust.push(self.ingress(child)?),
                            _ => return self.unknown(child, "trust"),
                        }
                    }
                }
                "crs" => {
                    if policy.crs.is_some() {
                        return self.at_node(node, "`crs` is set more than once");
                    }
                    let entries = self.entries(node, 1, 1, &["mode"])?;
                    policy.crs = Some(self.string(entries.args[0])?);
                    if node.children().is_some() {
                        policy.crs_default = Some(self.crs(node, &entries)?);
                    } else if !entries.props.is_empty() {
                        return self.at_node(node, "`mode` needs a block with the CRS settings");
                    }
                }
                "behavior" => {
                    let value = self.behavior(node)?;
                    self.set_once(&mut policy.behavior, node, value)?;
                }
                "route" => policy.routes.push(self.route(node)?),
                "scoring" => {
                    let value = self.scoring(node)?;
                    self.set_once(&mut policy.scoring, node, value)?;
                }
                "flow" => policy.flows.push(self.flow(node)?),
                "rule" => policy.rules.push(self.rule(node)?),
                "packs" => {
                    if !policy.packs.is_empty() || packs_seen {
                        return self.at_node(node, "`packs` is set more than once");
                    }
                    packs_seen = true;
                    policy.packs = self.packs(node)?;
                }
                "traps" => {
                    let value = self.traps(node)?;
                    self.set_once(&mut policy.traps, node, value)?;
                }
                "answers" => {
                    let value = self.answers(node)?;
                    self.set_once(&mut policy.answers, node, value)?;
                }
                "agents" => {
                    let value = self.agents(node)?;
                    self.set_once(&mut policy.agents, node, value)?;
                }
                "exception" => policy.exceptions.push(self.exception(node)?),
                "test" => policy.tests.push(self.test(node)?),
                other => {
                    return self.at_node(node, format!("unknown top-level node `{other}`"));
                }
            }
        }
        match version {
            Some(version) => policy.schema_version = version,
            None => {
                return Err(make_error(
                    self.input,
                    None,
                    "the document is missing `schema-version`".to_string(),
                ));
            }
        }
        Ok(policy)
    }

    fn ingress(&self, node: &KdlNode) -> Res<Ingress> {
        let entries = self.entries(node, 1, 1, &[])?;
        let id = self.string(entries.args[0])?;
        let (mut peer_cidrs, mut mtls_required, mut client_ip) = (None, None, None);
        for child in self.children(node)? {
            match child.name().value() {
                "peer-cidrs" => {
                    let entries = self.entries(child, 0, usize::MAX, &["list"])?;
                    self.no_children(child)?;
                    let value = match entries.props.as_slice() {
                        [] if !entries.args.is_empty() => {
                            PeerCidrs::Inline(self.strings(&entries.args)?)
                        }
                        [("list", entry)] if entries.args.is_empty() => PeerCidrs::Named {
                            list: self.string(entry)?,
                        },
                        _ => {
                            return self
                                .at_node(child, "expected inline networks or one list reference");
                        }
                    };
                    self.set_once(&mut peer_cidrs, child, value)?;
                }
                "mtls-required" => {
                    let entries = self.entries(child, 1, 1, &[])?;
                    self.no_children(child)?;
                    let value = self.boolean(entries.args[0])?;
                    self.set_once(&mut mtls_required, child, value)?;
                }
                "client-ip" => {
                    let entries = self.entries(child, 0, 0, &["header", "forwarded-for-hops"])?;
                    self.no_children(child)?;
                    let source = match entries.props.as_slice() {
                        [("header", entry)] => ClientIpSource::Header(self.string(entry)?),
                        [("forwarded-for-hops", entry)] => ClientIpSource::ForwardedFor {
                            trusted_hops: self.integer(entry)?,
                        },
                        _ => {
                            return self.at_node(
                                child,
                                "`client-ip` needs exactly one of `header` or `forwarded-for-hops`",
                            );
                        }
                    };
                    self.set_once(&mut client_ip, child, source)?;
                }
                _ => return self.unknown(child, "ingress"),
            }
        }
        Ok(Ingress {
            id,
            peer_cidrs: self.require(peer_cidrs, node, "peer-cidrs")?,
            mtls_required: mtls_required.unwrap_or(false),
            client_ip: self.require(client_ip, node, "client-ip")?,
        })
    }

    fn route(&self, node: &KdlNode) -> Res<Route> {
        let entries = self.entries(node, 1, 1, &[])?;
        let id = self.string(entries.args[0])?;
        let (mut matcher, mut upstream, mut on_engine_error, mut body) = (None, None, None, None);
        let (mut rules, mut rate_limits) = (Vec::new(), Vec::new());
        let mut cors = None;
        let mut crs = None;
        let mut rewrite = None;
        let mut transform = None;
        let mut compress = None;
        let mut cache = None;
        let mut aggregate = None;
        let mut ws = None;
        let mut grpc = None;
        let mut behavior = None;
        for child in self.children(node)? {
            match child.name().value() {
                "behavior" => {
                    let value = self.route_behavior(child)?;
                    self.set_once(&mut behavior, child, value)?;
                }
                "cors" => {
                    let value = self.cors(child)?;
                    self.set_once(&mut cors, child, Box::new(value))?;
                }
                "crs" => {
                    let entries = self.entries(child, 0, 1, &["mode"])?;
                    let value = match entries.args.first() {
                        None => Some(self.crs(child, &entries)?),
                        Some(arg) => {
                            let plain = entries.props.is_empty() && child.children().is_none();
                            if self.string(arg)? != "off" || !plain {
                                return self.at_node(
                                    child,
                                    "a route `crs` takes a block of settings, or only \"off\"",
                                );
                            }
                            None
                        }
                    };
                    self.set_once(&mut crs, child, value)?;
                }
                "match" => {
                    let value = self.route_match(child)?;
                    self.set_once(&mut matcher, child, value)?;
                }
                "upstream" => {
                    let value = self.single_string(child)?;
                    self.set_once(&mut upstream, child, value)?;
                }
                "on-engine-error" => {
                    let value = match self.single_string(child)?.as_str() {
                        "fail-open" => FailPolicy::FailOpen,
                        "fail-closed" => FailPolicy::FailClosed,
                        other => {
                            return self.at_node(
                                child,
                                format!(
                                    "expected \"fail-open\" or \"fail-closed\", found \"{other}\""
                                ),
                            );
                        }
                    };
                    self.set_once(&mut on_engine_error, child, value)?;
                }
                "body" => {
                    let value = self.body(child)?;
                    self.set_once(&mut body, child, value)?;
                }
                "rule" => rules.push(self.rule(child)?),
                "rate-limit" => rate_limits.push(self.rate_limit(child)?),
                "rewrite" => {
                    let value = self.rewrite(child)?;
                    self.set_once(&mut rewrite, child, value)?;
                }
                "transform-response" => {
                    let value = self.transform_response(child)?;
                    self.set_once(&mut transform, child, value)?;
                }
                "cache-response" => {
                    let value = self.cache_response(child)?;
                    self.set_once(&mut cache, child, value)?;
                }
                "compress-response" => {
                    let value = self.compress_response(child)?;
                    self.set_once(&mut compress, child, value)?;
                }
                "aggregate-response" => {
                    let value = self.aggregate_response(child)?;
                    self.set_once(&mut aggregate, child, value)?;
                }
                "ws-message" => {
                    let value = self.ws_message(child)?;
                    self.set_once(&mut ws, child, value)?;
                }
                "grpc" => {
                    let value = self.grpc(child)?;
                    self.set_once(&mut grpc, child, value)?;
                }
                _ => return self.unknown(child, "route"),
            }
        }
        Ok(Route {
            id,
            matcher: self.require(matcher, node, "match")?,
            upstream: self.require(upstream, node, "upstream")?,
            on_engine_error: self.require(on_engine_error, node, "on-engine-error")?,
            body,
            rules,
            rate_limits,
            cors,
            crs_off: matches!(crs, Some(None)),
            crs: crs.flatten(),
            rewrite,
            transform_response: transform,
            compress_response: compress,
            cache_response: cache,
            aggregate_response: aggregate,
            ws_message: ws,
            grpc,
            behavior,
        })
    }

    fn cache_response(&self, node: &KdlNode) -> Res<CacheResponse> {
        self.entries(node, 0, 0, &[])?;
        let (mut ttl, mut max_bytes, mut content_types, mut vary) = (None, None, None, None);
        for child in self.children(node)? {
            let name = child.name().value();
            let many = matches!(name, "content-type" | "vary");
            let entries = self.entries(child, 1, if many { usize::MAX } else { 1 }, &[])?;
            self.no_children(child)?;
            match name {
                "ttl" => {
                    let value = self.integer::<u64>(entries.args[0])?;
                    self.set_once(&mut ttl, child, value)?;
                }
                "max-bytes" => {
                    let value = self.integer::<u64>(entries.args[0])?;
                    self.set_once(&mut max_bytes, child, value)?;
                }
                "content-type" => {
                    let value = self.strings(&entries.args)?;
                    self.set_once(&mut content_types, child, value)?;
                }
                "vary" => {
                    let value = self.strings(&entries.args)?;
                    self.set_once(&mut vary, child, value)?;
                }
                _ => return self.unknown(child, "cache-response"),
            }
        }
        Ok(CacheResponse {
            ttl: self.require(ttl, node, "ttl")?,
            max_bytes,
            content_types: self.require(content_types, node, "content-type")?,
            vary: vary.unwrap_or_default(),
        })
    }

    fn compress_response(&self, node: &KdlNode) -> Res<CompressResponse> {
        self.entries(node, 0, 0, &[])?;
        let (mut codings, mut level, mut min_bytes) = (None, None, None);
        let (mut max_bytes, mut content_types) = (None, None);
        for child in self.children(node)? {
            let name = child.name().value();
            let many = matches!(name, "coding" | "content-type");
            let entries = self.entries(child, 1, if many { usize::MAX } else { 1 }, &[])?;
            self.no_children(child)?;
            match name {
                "coding" => {
                    let value = self.strings(&entries.args)?;
                    self.set_once(&mut codings, child, value)?;
                }
                "level" => {
                    let value = self.integer::<u32>(entries.args[0])?;
                    self.set_once(&mut level, child, value)?;
                }
                "min-bytes" => {
                    let value = self.integer::<u64>(entries.args[0])?;
                    self.set_once(&mut min_bytes, child, value)?;
                }
                "max-bytes" => {
                    let value = self.integer::<u64>(entries.args[0])?;
                    self.set_once(&mut max_bytes, child, value)?;
                }
                "content-type" => {
                    let value = self.strings(&entries.args)?;
                    self.set_once(&mut content_types, child, value)?;
                }
                _ => return self.unknown(child, "compress-response"),
            }
        }
        Ok(CompressResponse {
            codings: codings.unwrap_or_default(),
            level,
            min_bytes,
            max_bytes,
            content_types: content_types.unwrap_or_default(),
        })
    }

    fn aggregate_response(&self, node: &KdlNode) -> Res<AggregateResponse> {
        self.entries(node, 0, 0, &[])?;
        let (mut timeout, mut backend_timeout) = (None, None);
        let (mut max_bytes, mut max_total_bytes) = (None, None);
        let mut on_failure = None;
        let mut backends = Vec::new();
        for child in self.children(node)? {
            match child.name().value() {
                "backend" => backends.push(self.aggregate_backend(child)?),
                "on-failure" => {
                    let value = match self.single_string(child)?.as_str() {
                        "all" => AggregateFailure::All,
                        "partial" => AggregateFailure::Partial,
                        other => {
                            return self.at_node(
                                child,
                                format!("expected \"all\" or \"partial\", found \"{other}\""),
                            );
                        }
                    };
                    self.set_once(&mut on_failure, child, value)?;
                }
                name @ ("timeout" | "backend-timeout") => {
                    let entries = self.entries(child, 1, 1, &[])?;
                    self.no_children(child)?;
                    let value = self.string(entries.args[0])?;
                    let slot = if name == "timeout" {
                        &mut timeout
                    } else {
                        &mut backend_timeout
                    };
                    self.set_once(slot, child, value)?;
                }
                name @ ("max-bytes" | "max-total-bytes") => {
                    let entries = self.entries(child, 1, 1, &[])?;
                    self.no_children(child)?;
                    let value = self.integer::<u64>(entries.args[0])?;
                    let slot = if name == "max-bytes" {
                        &mut max_bytes
                    } else {
                        &mut max_total_bytes
                    };
                    self.set_once(slot, child, value)?;
                }
                _ => return self.unknown(child, "aggregate-response"),
            }
        }
        Ok(AggregateResponse {
            timeout: self.require(timeout, node, "timeout")?,
            backend_timeout,
            max_bytes,
            max_total_bytes,
            on_failure: on_failure.unwrap_or_default(),
            backends,
        })
    }

    fn grpc(&self, node: &KdlNode) -> Res<Grpc> {
        self.entries(node, 0, 0, &[])?;
        let (mut message, mut stream, mut deadline) = (None, None, None);
        for child in self.children(node)? {
            self.no_children(child)?;
            let entries = self.entries(child, 1, 1, &[])?;
            match child.name().value() {
                "max-message-bytes" => {
                    let value = self.integer::<u64>(entries.args[0])?;
                    self.set_once(&mut message, child, value)?;
                }
                "max-stream-bytes" => {
                    let value = self.integer::<u64>(entries.args[0])?;
                    self.set_once(&mut stream, child, value)?;
                }
                "deadline" => {
                    let value = self.string(entries.args[0])?;
                    self.set_once(&mut deadline, child, value)?;
                }
                _ => return self.unknown(child, "grpc"),
            }
        }
        Ok(Grpc {
            max_message_bytes: message,
            max_stream_bytes: stream,
            deadline,
        })
    }

    fn ws_message(&self, node: &KdlNode) -> Res<WsMessage> {
        self.entries(node, 0, 0, &[])?;
        let (mut mode, mut on_uninspectable) = (None, None);
        let (mut frame, mut message, mut fragments) = (None, None, None);
        let (mut deadline, mut rate) = (None, None);
        for child in self.children(node)? {
            self.no_children(child)?;
            match child.name().value() {
                "mode" => {
                    let value = self.single_variant(child)?;
                    self.set_once(&mut mode, child, value)?;
                }
                "on-uninspectable" => {
                    let value = self.single_variant(child)?;
                    self.set_once(&mut on_uninspectable, child, value)?;
                }
                name @ ("max-frame-bytes" | "max-message-bytes") => {
                    let entries = self.entries(child, 1, 1, &[])?;
                    let value = self.integer::<u64>(entries.args[0])?;
                    let slot = if name == "max-frame-bytes" {
                        &mut frame
                    } else {
                        &mut message
                    };
                    self.set_once(slot, child, value)?;
                }
                "max-fragments" => {
                    let entries = self.entries(child, 1, 1, &[])?;
                    let value = self.integer::<u32>(entries.args[0])?;
                    self.set_once(&mut fragments, child, value)?;
                }
                "rate" => {
                    let entries = self.entries(child, 1, 1, &[])?;
                    let value = self.integer::<u32>(entries.args[0])?;
                    self.set_once(&mut rate, child, value)?;
                }
                "deadline" => {
                    let entries = self.entries(child, 1, 1, &[])?;
                    let value = self.string(entries.args[0])?;
                    self.set_once(&mut deadline, child, value)?;
                }
                _ => return self.unknown(child, "ws-message"),
            }
        }
        Ok(WsMessage {
            mode: mode.unwrap_or_default(),
            max_frame_bytes: frame,
            max_message_bytes: message,
            max_fragments: fragments,
            deadline,
            rate,
            on_uninspectable: on_uninspectable.unwrap_or_default(),
        })
    }

    fn aggregate_backend(&self, node: &KdlNode) -> Res<AggregateBackend> {
        let entries = self.entries(node, 1, 1, &["path", "key"])?;
        let upstream = self.string(entries.args[0])?;
        let (mut path, mut key) = (None, None);
        for (name, entry) in entries.props {
            let value = self.string(entry)?;
            let slot = if name == "path" { &mut path } else { &mut key };
            self.set_once(slot, node, value)?;
        }
        let mut forward_headers = Vec::new();
        if let Some(children) = node.children() {
            for child in children.nodes() {
                match child.name().value() {
                    "forward-header" => forward_headers.push(self.single_string(child)?),
                    _ => return self.unknown(child, "backend"),
                }
            }
        }
        Ok(AggregateBackend {
            upstream,
            path: self.require(path, node, "path")?,
            key: self.require(key, node, "key")?,
            forward_headers,
        })
    }

    fn transform_response(&self, node: &KdlNode) -> Res<TransformResponse> {
        self.entries(node, 0, 0, &[])?;
        let mut max_bytes = None;
        let mut json = None;
        for child in self.children(node)? {
            match child.name().value() {
                "max-bytes" => {
                    let entries = self.entries(child, 1, 1, &[])?;
                    self.no_children(child)?;
                    let value = self.integer::<u64>(entries.args[0])?;
                    self.set_once(&mut max_bytes, child, value)?;
                }
                "json" => {
                    let value = self.transform_json(child)?;
                    self.set_once(&mut json, child, value)?;
                }
                _ => return self.unknown(child, "transform-response"),
            }
        }
        Ok(TransformResponse {
            max_bytes,
            json: self.require(json, node, "json")?,
        })
    }

    fn transform_json(&self, node: &KdlNode) -> Res<TransformJson> {
        self.entries(node, 0, 0, &[])?;
        let mut operations = Vec::new();
        for child in self.children(node)? {
            let entries = self.entries(
                child,
                match child.name().value() {
                    "keep" => 1,
                    _ => 1,
                },
                match child.name().value() {
                    "keep" => usize::MAX,
                    "rename" => 1,
                    _ => 1,
                },
                match child.name().value() {
                    "rename" => &["to"],
                    _ => &[],
                },
            )?;
            self.no_children(child)?;
            operations.push(match child.name().value() {
                "remove" => TransformOp::Remove {
                    pointer: self.string(entries.args[0])?,
                },
                "rename" => {
                    let mut to = None;
                    for (key, entry) in &entries.props {
                        if *key == "to" {
                            to = Some(self.string(entry)?);
                        }
                    }
                    TransformOp::Rename {
                        pointer: self.string(entries.args[0])?,
                        to: self.require(to, child, "to")?,
                    }
                }
                "keep" => TransformOp::Keep {
                    pointers: self.strings(&entries.args)?,
                },
                _ => return self.unknown(child, "json"),
            });
        }
        Ok(TransformJson { operations })
    }

    fn rewrite(&self, node: &KdlNode) -> Res<Rewrite> {
        self.entries(node, 0, 0, &[])?;
        let mut request_headers = Vec::new();
        let mut host = None;
        let (mut strip_prefix, mut prepend_prefix) = (None, None);
        for child in self.children(node)? {
            match child.name().value() {
                "request-header" => {
                    let entries = self.entries(child, 1, 1, &["set", "remove"])?;
                    self.no_children(child)?;
                    let name = self.string(entries.args[0])?;
                    let (mut set, mut remove) = (None, None);
                    for (key, entry) in &entries.props {
                        match *key {
                            "set" => set = Some(self.string(entry)?),
                            _ => remove = Some(self.boolean(entry)?),
                        }
                    }
                    request_headers.push(HeaderEdit {
                        name,
                        set,
                        remove: remove.unwrap_or(false),
                    });
                }
                "host" => {
                    let value = self.single_string(child)?;
                    self.set_once(&mut host, child, value)?;
                }
                "path" => {
                    let entries = self.entries(child, 0, 0, &["strip-prefix", "prepend-prefix"])?;
                    self.no_children(child)?;
                    if entries.props.is_empty() {
                        return self
                            .at_node(child, "`path` needs `strip-prefix` or `prepend-prefix`");
                    }
                    for (key, entry) in &entries.props {
                        match *key {
                            "strip-prefix" => strip_prefix = Some(self.string(entry)?),
                            _ => prepend_prefix = Some(self.string(entry)?),
                        }
                    }
                }
                _ => return self.unknown(child, "rewrite"),
            }
        }
        Ok(Rewrite {
            request_headers,
            host,
            strip_prefix,
            prepend_prefix,
        })
    }

    fn cors(&self, node: &KdlNode) -> Res<Cors> {
        let entries = self.entries(node, 0, 0, &["credentials", "max-age"])?;
        let (mut credentials, mut max_age) = (false, 0);
        for (key, entry) in entries.props {
            if key == "credentials" {
                credentials = self.boolean(entry)?;
            } else {
                max_age = self.integer(entry)?;
            }
        }
        let (mut origins, mut methods, mut headers, mut expose) = (None, None, None, None);
        for child in self.children(node)? {
            let slot = match child.name().value() {
                "origins" => &mut origins,
                "methods" => &mut methods,
                "headers" => &mut headers,
                "expose" => &mut expose,
                _ => return self.unknown(child, "cors"),
            };
            self.set_once(slot, child, self.string_list(child)?)?;
        }
        Ok(Cors {
            origins: self.require(origins, node, "origins")?,
            methods: self.require(methods, node, "methods")?,
            headers: headers.unwrap_or_default(),
            expose: expose.unwrap_or_default(),
            credentials,
            max_age,
        })
    }

    fn crs(&self, node: &KdlNode, entries: &Entries<'_>) -> Res<Crs> {
        let mode = self.mode(entries)?;
        let (mut max_bytes, mut max_inspect_time, mut on_incomplete) = (None, None, None);
        let mut inspect_responses = None;
        let (mut detection_level, mut blocking_level) = (None, None);
        for child in self.children(node)? {
            match child.name().value() {
                "max-bytes" => {
                    let entries = self.entries(child, 1, 1, &[])?;
                    self.no_children(child)?;
                    let value = self.integer::<u64>(entries.args[0])?;
                    self.set_once(&mut max_bytes, child, value)?;
                }
                "max-inspect-time" => {
                    let value = self.single_string(child)?;
                    self.set_once(&mut max_inspect_time, child, value)?;
                }
                "on-incomplete" => {
                    let value = self.body_failure(child)?;
                    self.set_once(&mut on_incomplete, child, value)?;
                }
                "inspect-responses" => {
                    let entries = self.entries(child, 1, 1, &[])?;
                    self.no_children(child)?;
                    let value = self.boolean(entries.args[0])?;
                    self.set_once(&mut inspect_responses, child, value)?;
                }
                name @ ("detection-level" | "blocking-level") => {
                    let entries = self.entries(child, 1, 1, &[])?;
                    self.no_children(child)?;
                    let value = self.integer::<u8>(entries.args[0])?;
                    let level = match name {
                        "detection-level" => &mut detection_level,
                        _ => &mut blocking_level,
                    };
                    self.set_once(level, child, value)?;
                }
                _ => return self.unknown(child, "crs"),
            }
        }
        Ok(Crs {
            mode,
            max_bytes: self.require(max_bytes, node, "max-bytes")?,
            max_inspect_time: self.require(max_inspect_time, node, "max-inspect-time")?,
            on_incomplete: self.require(on_incomplete, node, "on-incomplete")?,
            inspect_responses: inspect_responses.unwrap_or(false),
            detection_level: detection_level.unwrap_or(1),
            blocking_level: blocking_level.unwrap_or(1),
        })
    }

    fn route_match(&self, node: &KdlNode) -> Res<RouteMatch> {
        let entries = self.entries(node, 0, 0, &["host", "method", "path", "path-prefix"])?;
        let mut matcher = RouteMatch::default();
        for (key, entry) in &entries.props {
            let value = self.string(entry)?;
            match *key {
                "host" => matcher.host = Some(value),
                "method" => matcher.methods = vec![value],
                "path" => matcher.path = Some(value),
                _ => matcher.path_prefix = Some(value),
            }
        }
        if let Some(children) = node.children() {
            for child in children.nodes() {
                match child.name().value() {
                    "methods" => {
                        if !matcher.methods.is_empty() {
                            return self.at_node(child, "methods are set more than once");
                        }
                        matcher.methods = self.string_list(child)?;
                    }
                    _ => return self.unknown(child, "match"),
                }
            }
        }
        Ok(matcher)
    }

    fn body(&self, node: &KdlNode) -> Res<Body> {
        let entries = self.entries(node, 0, 0, &["content-type"])?;
        let content_type = match entries.props.as_slice() {
            [(_, entry)] => self.string(entry)?,
            _ => return self.at_node(node, "`body` is missing `content-type`"),
        };
        let mut max_keys = None;
        let (mut max_bytes, mut max_depth, mut max_inspect_time) = (None, None, None);
        let (mut on_oversize, mut on_unparseable, mut schema) = (None, None, None);
        for child in self.children(node)? {
            match child.name().value() {
                "max-bytes" => {
                    let entries = self.entries(child, 1, 1, &[])?;
                    self.no_children(child)?;
                    let value = self.integer::<u64>(entries.args[0])?;
                    self.set_once(&mut max_bytes, child, value)?;
                }
                "max-keys" => {
                    let entries = self.entries(child, 1, 1, &[])?;
                    self.no_children(child)?;
                    self.set_once(&mut max_keys, child, self.integer::<u32>(entries.args[0])?)?;
                }
                "max-depth" => {
                    let entries = self.entries(child, 1, 1, &[])?;
                    self.no_children(child)?;
                    let value = self.integer::<u16>(entries.args[0])?;
                    self.set_once(&mut max_depth, child, value)?;
                }
                "max-inspect-time" => {
                    let value = self.single_string(child)?;
                    self.set_once(&mut max_inspect_time, child, value)?;
                }
                "on-oversize" => {
                    let value = self.body_failure(child)?;
                    self.set_once(&mut on_oversize, child, value)?;
                }
                "on-unparseable" => {
                    let value = self.body_failure(child)?;
                    self.set_once(&mut on_unparseable, child, value)?;
                }
                "schema" => {
                    let value = self.single_string(child)?;
                    self.set_once(&mut schema, child, value)?;
                }
                _ => return self.unknown(child, "body"),
            }
        }
        Ok(Body {
            content_type,
            max_bytes: self.require(max_bytes, node, "max-bytes")?,
            max_depth,
            max_keys,
            max_inspect_time: self.require(max_inspect_time, node, "max-inspect-time")?,
            on_oversize: self.require(on_oversize, node, "on-oversize")?,
            on_unparseable: self.require(on_unparseable, node, "on-unparseable")?,
            schema,
        })
    }

    fn body_failure(&self, node: &KdlNode) -> Res<BodyFailure> {
        let entries = self.entries(node, 1, 1, &["status"])?;
        self.no_children(node)?;
        let status = entries.props.first().map(|(_, entry)| *entry);
        match (self.string(entries.args[0])?.as_str(), status) {
            ("pass", None) => Ok(BodyFailure::Pass),
            ("pass", Some(entry)) => self.at_entry(entry, "\"pass\" does not take a status"),
            ("block", Some(entry)) => Ok(BodyFailure::Block {
                status: self.integer(entry)?,
            }),
            ("block", None) => self.at_node(node, "\"block\" needs a `status`"),
            (other, _) => self.at_node(
                node,
                format!("expected \"block\" or \"pass\", found \"{other}\""),
            ),
        }
    }

    fn mode(&self, entries: &Entries<'_>) -> Res<Mode> {
        match entries.props.iter().find(|(key, _)| *key == "mode") {
            None => Ok(Mode::Enforce),
            Some((_, entry)) => match self.string(entry)?.as_str() {
                "enforce" => Ok(Mode::Enforce),
                "shadow" => Ok(Mode::Shadow),
                other => self.at_entry(
                    entry,
                    format!("expected \"enforce\" or \"shadow\", found \"{other}\""),
                ),
            },
        }
    }

    fn rule(&self, node: &KdlNode) -> Res<Rule> {
        let entries = self.entries(node, 1, 1, &["mode"])?;
        let id = self.string(entries.args[0])?;
        let mode = self.mode(&entries)?;
        let (mut when, mut action) = (None, None);
        for child in self.children(node)? {
            match child.name().value() {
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
        Ok(Rule {
            id,
            mode,
            when: self.require(when, node, "when")?,
            action: self.require(action, node, "action")?,
        })
    }

    fn when(&self, node: &KdlNode) -> Res<Condition> {
        self.entries(node, 0, 0, &[])?;
        let mut conditions = self.conditions(self.children(node)?)?;
        match conditions.len() {
            0 => self.at_node(node, "`when` needs at least one condition"),
            1 => Ok(conditions.remove(0)),
            _ => Ok(Condition::All(conditions)),
        }
    }

    fn conditions(&self, nodes: &[KdlNode]) -> Res<Vec<Condition>> {
        nodes.iter().map(|node| self.condition(node)).collect()
    }

    fn condition(&self, node: &KdlNode) -> Res<Condition> {
        const STR_OPS: [&str; 5] = ["exact", "prefix", "suffix", "contains", "regex"];
        const VALUE_OPS: [&str; 7] = [
            "absent", "present", "exact", "prefix", "suffix", "contains", "regex",
        ];
        const JSON_OPS: [&str; 9] = [
            "absent", "present", "gt", "lt", "exact", "prefix", "suffix", "contains", "regex",
        ];
        let name = node.name().value();
        match name {
            "all" | "any" => {
                self.entries(node, 0, 0, &[])?;
                let children = self.conditions(self.children(node)?)?;
                Ok(if name == "all" {
                    Condition::All(children)
                } else {
                    Condition::Any(children)
                })
            }
            "not" => {
                self.entries(node, 0, 0, &[])?;
                let mut children = self.conditions(self.children(node)?)?;
                if children.len() != 1 {
                    return self.at_node(node, "`not` takes exactly one condition");
                }
                Ok(Condition::Not(Box::new(children.remove(0))))
            }
            "ip" => Ok(Condition::Ip(self.string_list(node)?)),
            "country" => Ok(Condition::Country(self.string_list(node)?)),
            "method" => Ok(Condition::Method(self.string_list(node)?)),
            "json-key-anywhere" => Ok(Condition::JsonKeyAnywhere(self.string_list(node)?)),
            "address" => {
                let entries = self.entries(node, 0, 0, &["in-list"])?;
                self.no_children(node)?;
                let entry = self.need(node, &entries, "in-list")?;
                Ok(Condition::AddressList(self.string(entry)?))
            }
            "bot" => {
                let entries = self.entries(node, 1, 1, &[])?;
                self.no_children(node)?;
                Ok(Condition::Bot(self.string(entries.args[0])?))
            }
            "ssrf-target" => {
                let entries = self.entries(node, 0, 0, &["query", "json", "form"])?;
                self.no_children(node)?;
                let (key, entry) = self.one_operator(node, &entries)?;
                let value = self.string(entry)?;
                Ok(Condition::SsrfTarget(match key {
                    "query" => SsrfSource::Query(value),
                    "json" => SsrfSource::Json(value),
                    _ => SsrfSource::Form(value),
                }))
            }
            "asn" => {
                let entries = self.entries(node, 1, usize::MAX, &[])?;
                self.no_children(node)?;
                let numbers = entries
                    .args
                    .iter()
                    .map(|entry| self.integer::<u32>(entry))
                    .collect::<Res<_>>()?;
                Ok(Condition::Asn(numbers))
            }
            "host" | "path" => {
                let entries = self.entries(node, 0, 0, &STR_OPS)?;
                self.no_children(node)?;
                let (key, entry) = self.one_operator(node, &entries)?;
                let matcher = self.str_match(key, entry)?;
                Ok(if name == "host" {
                    Condition::Host(matcher)
                } else {
                    Condition::Path(matcher)
                })
            }
            "header" | "query" => {
                let entries = self.entries(node, 1, 1, &VALUE_OPS)?;
                self.no_children(node)?;
                let field = self.string(entries.args[0])?;
                let (key, entry) = self.one_operator(node, &entries)?;
                let matcher = match key {
                    "absent" => {
                        self.flag(entry)?;
                        ValueMatch::Absent
                    }
                    "present" => {
                        self.flag(entry)?;
                        ValueMatch::Present
                    }
                    _ => match self.str_match(key, entry)? {
                        StrMatch::Exact(value) => ValueMatch::Exact(value),
                        StrMatch::Prefix(value) => ValueMatch::Prefix(value),
                        StrMatch::Suffix(value) => ValueMatch::Suffix(value),
                        StrMatch::Contains(value) => ValueMatch::Contains(value),
                        StrMatch::Regex(value) => ValueMatch::Regex(value),
                    },
                };
                Ok(if name == "header" {
                    Condition::Header {
                        name: field,
                        matcher,
                    }
                } else {
                    Condition::Query {
                        name: field,
                        matcher,
                    }
                })
            }
            "json" => {
                let entries = self.entries(node, 1, 1, &JSON_OPS)?;
                let pointer = self.string(entries.args[0])?;
                let matcher = match node.children() {
                    Some(children) => {
                        if !entries.props.is_empty() {
                            return self
                                .at_node(node, "`json` takes one operator, found a block as well");
                        }
                        match children.nodes() {
                            [only] if only.name().value() == "in" => {
                                let values = self.entries(only, 1, usize::MAX, &[])?;
                                self.no_children(only)?;
                                JsonMatch::In(
                                    values
                                        .args
                                        .iter()
                                        .map(|entry| self.scalar(entry))
                                        .collect::<Res<_>>()?,
                                )
                            }
                            _ => {
                                return self
                                    .at_node(node, "a `json` block takes exactly one `in` node");
                            }
                        }
                    }
                    None => {
                        let (key, entry) = self.one_operator(node, &entries)?;
                        match key {
                            "absent" => {
                                self.flag(entry)?;
                                JsonMatch::Absent
                            }
                            "present" => {
                                self.flag(entry)?;
                                JsonMatch::Present
                            }
                            "gt" => JsonMatch::Gt(self.float(entry)?),
                            "lt" => JsonMatch::Lt(self.float(entry)?),
                            _ => match self.str_match(key, entry)? {
                                StrMatch::Exact(value) => JsonMatch::Exact(value),
                                StrMatch::Prefix(value) => JsonMatch::Prefix(value),
                                StrMatch::Suffix(value) => JsonMatch::Suffix(value),
                                StrMatch::Contains(value) => JsonMatch::Contains(value),
                                StrMatch::Regex(value) => JsonMatch::Regex(value),
                            },
                        }
                    }
                };
                Ok(Condition::Json { pointer, matcher })
            }
            other => self.at_node(node, format!("unknown condition `{other}`")),
        }
    }

    fn one_operator<'n>(
        &self,
        node: &KdlNode,
        entries: &Entries<'n>,
    ) -> Res<(&'n str, &'n KdlEntry)> {
        match entries.props.as_slice() {
            [(key, entry)] => Ok((*key, *entry)),
            [] => self.at_node(node, format!("`{}` needs an operator", node.name().value())),
            _ => self.at_node(
                node,
                format!("`{}` takes exactly one operator", node.name().value()),
            ),
        }
    }

    fn flag(&self, entry: &KdlEntry) -> Res<()> {
        if self.boolean(entry)? {
            Ok(())
        } else {
            self.at_entry(entry, "this flag can only be #true")
        }
    }

    fn str_match(&self, key: &str, entry: &KdlEntry) -> Res<StrMatch> {
        let value = self.string(entry)?;
        Ok(match key {
            "exact" => StrMatch::Exact(value),
            "prefix" => StrMatch::Prefix(value),
            "suffix" => StrMatch::Suffix(value),
            "contains" => StrMatch::Contains(value),
            _ => StrMatch::Regex(value),
        })
    }

    fn scalar(&self, entry: &KdlEntry) -> Res<Scalar> {
        match entry.value() {
            KdlValue::String(value) => Ok(Scalar::String(value.clone())),
            KdlValue::Bool(value) => Ok(Scalar::Bool(*value)),
            KdlValue::Integer(_) | KdlValue::Float(_) => Ok(Scalar::Number(self.float(entry)?)),
            KdlValue::Null => self.at_entry(entry, "#null is not allowed here"),
        }
    }

    fn action(&self, node: &KdlNode) -> Res<Action> {
        let entries = self.entries(
            node,
            1,
            1,
            &["status", "body", "to", "strip-credentials", "reason"],
        )?;
        self.no_children(node)?;
        let kind = match self.string(entries.args[0])?.as_str() {
            "block" => ActionKind::Block,
            "respond" => ActionKind::Respond,
            "divert" => ActionKind::Divert,
            other => {
                return self.at_entry(
                    entries.args[0],
                    format!("expected \"block\", \"respond\", or \"divert\", found \"{other}\""),
                );
            }
        };
        let mut action = Action {
            kind,
            status: None,
            body: None,
            to: None,
            strip_credentials: None,
            reason: String::new(),
        };
        let mut reason = None;
        for (key, entry) in &entries.props {
            match *key {
                "status" => action.status = Some(self.integer(entry)?),
                "body" => action.body = Some(self.string(entry)?),
                "to" => action.to = Some(self.string(entry)?),
                "strip-credentials" => action.strip_credentials = Some(self.boolean(entry)?),
                _ => reason = Some(self.string(entry)?),
            }
        }
        action.reason = self.require(reason, node, "reason")?;
        Ok(action)
    }

    fn rate_limit(&self, node: &KdlNode) -> Res<RateLimit> {
        let entries = self.entries(node, 1, 1, &["mode"])?;
        let id = self.string(entries.args[0])?;
        let mode = self.mode(&entries)?;
        let mut key = Vec::new();
        let mut when = None;
        let (mut limit, mut scope, mut on_store_error, mut action) = (None, None, None, None);
        for child in self.children(node)? {
            match child.name().value() {
                "when" => {
                    let value = self.when(child)?;
                    self.set_once(&mut when, child, value)?;
                }
                "key" => key.push(self.key_part(child)?),
                "limit" => {
                    let entries = self.entries(child, 1, 1, &["per", "burst"])?;
                    self.no_children(child)?;
                    let count = self.integer::<u32>(entries.args[0])?;
                    let (mut per, mut burst) = (None, 0);
                    for (key, entry) in &entries.props {
                        match *key {
                            "per" => per = Some(self.string(entry)?),
                            _ => burst = self.integer::<u32>(entry)?,
                        }
                    }
                    let per = self.require(per, child, "per")?;
                    self.set_once(&mut limit, child, (count, per, burst))?;
                }
                "scope" => {
                    let value = match self.single_string(child)?.as_str() {
                        "local" => LimitScope::Local,
                        "global" => LimitScope::Global,
                        other => {
                            return self.at_node(
                                child,
                                format!("expected \"local\" or \"global\", found \"{other}\""),
                            );
                        }
                    };
                    self.set_once(&mut scope, child, value)?;
                }
                "on-store-error" => {
                    let value = match self.single_string(child)?.as_str() {
                        "local" => StoreErrorPolicy::Local,
                        "local-full" => StoreErrorPolicy::LocalFull,
                        other => {
                            return self.at_node(
                                child,
                                format!("expected \"local\" or \"local-full\", found \"{other}\""),
                            );
                        }
                    };
                    self.set_once(&mut on_store_error, child, value)?;
                }
                "action" => {
                    let value = self.action(child)?;
                    self.set_once(&mut action, child, value)?;
                }
                _ => return self.unknown(child, "rate-limit"),
            }
        }
        let (limit, per, burst) = self.require(limit, node, "limit")?;
        Ok(RateLimit {
            id,
            mode,
            when,
            key,
            limit,
            per,
            burst,
            scope: self.require(scope, node, "scope")?,
            on_store_error: self.require(on_store_error, node, "on-store-error")?,
            action: self.require(action, node, "action")?,
        })
    }

    fn key_part(&self, node: &KdlNode) -> Res<KeyPart> {
        let entries = self.entries(node, 1, 2, &["v4", "v6", "lowercase", "hash"])?;
        self.no_children(node)?;
        let kind = self.string(entries.args[0])?;
        let extra = entries.args.get(1).copied();
        let prop = |name: &str| {
            entries
                .props
                .iter()
                .find(|(key, _)| *key == name)
                .map(|(_, entry)| *entry)
        };
        let only_props = |allowed: &[&str]| -> Res<()> {
            match entries.props.iter().find(|(key, _)| !allowed.contains(key)) {
                Some((key, entry)) => self.at_entry(
                    entry,
                    format!("property `{key}` does not apply to key \"{kind}\""),
                ),
                None => Ok(()),
            }
        };
        let no_extra = || -> Res<()> {
            match extra {
                Some(entry) => {
                    self.at_entry(entry, format!("key \"{kind}\" takes no second argument"))
                }
                None => Ok(()),
            }
        };
        match kind.as_str() {
            "client-ip" | "host" | "method" | "jwt-subject" => {
                no_extra()?;
                only_props(&[])?;
                Ok(match kind.as_str() {
                    "client-ip" => KeyPart::ClientIp,
                    "host" => KeyPart::Host,
                    "jwt-subject" => KeyPart::JwtSubject,
                    _ => KeyPart::Method,
                })
            }
            "client-prefix" => {
                no_extra()?;
                only_props(&["v4", "v6"])?;
                match (prop("v4"), prop("v6")) {
                    (Some(v4), Some(v6)) => Ok(KeyPart::ClientPrefix {
                        v4: self.integer(v4)?,
                        v6: self.integer(v6)?,
                    }),
                    _ => self.at_node(node, "key \"client-prefix\" needs `v4` and `v6`"),
                }
            }
            "header" => {
                only_props(&[])?;
                match extra {
                    Some(entry) => Ok(KeyPart::Header(self.string(entry)?)),
                    None => self.at_node(node, "key \"header\" needs a header name"),
                }
            }
            "json" => {
                only_props(&["lowercase", "hash"])?;
                let flag = |name: &str| -> Res<bool> {
                    prop(name).map_or(Ok(false), |entry| self.boolean(entry))
                };
                match extra {
                    Some(entry) => Ok(KeyPart::Json {
                        pointer: self.string(entry)?,
                        lowercase: flag("lowercase")?,
                        hash: flag("hash")?,
                    }),
                    None => self.at_node(node, "key \"json\" needs a JSON Pointer"),
                }
            }
            other => self.at_entry(entries.args[0], format!("unknown key kind \"{other}\"")),
        }
    }

    fn exception(&self, node: &KdlNode) -> Res<Exception> {
        let entries = self.entries(node, 1, 1, &["expires", "owner"])?;
        let id = self.string(entries.args[0])?;
        let (mut expires, mut owner) = (None, None);
        for (key, entry) in &entries.props {
            match *key {
                "expires" => expires = Some(self.string(entry)?),
                _ => owner = Some(self.string(entry)?),
            }
        }
        let (mut rule, mut when) = (None, None);
        for child in self.children(node)? {
            match child.name().value() {
                "rule" => {
                    let value = self.single_string(child)?;
                    self.set_once(&mut rule, child, value)?;
                }
                "when" => {
                    let value = self.when(child)?;
                    self.set_once(&mut when, child, value)?;
                }
                _ => return self.unknown(child, "exception"),
            }
        }
        Ok(Exception {
            id,
            rule: self.require(rule, node, "rule")?,
            when: self.require(when, node, "when")?,
            expires: self.require(expires, node, "expires")?,
            owner: self.require(owner, node, "owner")?,
        })
    }

    fn test(&self, node: &KdlNode) -> Res<TestCase> {
        let entries = self.entries(node, 1, 1, &[])?;
        let name = self.string(entries.args[0])?;
        let (mut request, mut expect) = (None, None);
        for child in self.children(node)? {
            match child.name().value() {
                "request" => {
                    let value = self.test_request(child)?;
                    self.set_once(&mut request, child, value)?;
                }
                "expect" => {
                    let entries = self.entries(child, 1, 1, &["reason"])?;
                    self.no_children(child)?;
                    let action = match self.string(entries.args[0])?.as_str() {
                        "allow" => ExpectAction::Allow,
                        "block" => ExpectAction::Block,
                        "respond" => ExpectAction::Respond,
                        "divert" => ExpectAction::Divert,
                        other => {
                            return self.at_entry(
                                entries.args[0],
                                format!("unknown expected action \"{other}\""),
                            );
                        }
                    };
                    let reason = match entries.props.first() {
                        Some((_, entry)) => Some(self.string(entry)?),
                        None => None,
                    };
                    self.set_once(&mut expect, child, Expect { action, reason })?;
                }
                _ => return self.unknown(child, "test"),
            }
        }
        Ok(TestCase {
            name,
            request: self.require(request, node, "request")?,
            expect: self.require(expect, node, "expect")?,
        })
    }

    fn test_request(&self, node: &KdlNode) -> Res<TestRequest> {
        let entries = self.entries(
            node,
            0,
            0,
            &["method", "host", "path", "ip", "country", "asn", "body"],
        )?;
        let mut request = TestRequest::default();
        let (mut method, mut path) = (None, None);
        for (key, entry) in &entries.props {
            match *key {
                "method" => method = Some(self.string(entry)?),
                "path" => path = Some(self.string(entry)?),
                "host" => request.host = Some(self.string(entry)?),
                "ip" => request.ip = Some(self.string(entry)?),
                "country" => request.country = Some(self.string(entry)?),
                "asn" => request.asn = Some(self.integer(entry)?),
                _ => request.body = Some(self.string(entry)?),
            }
        }
        request.method = self.require(method, node, "method")?;
        request.path = self.require(path, node, "path")?;
        if let Some(children) = node.children() {
            for child in children.nodes() {
                match child.name().value() {
                    "header" => {
                        let entries = self.entries(child, 2, 2, &[])?;
                        self.no_children(child)?;
                        request
                            .headers
                            .push((self.string(entries.args[0])?, self.string(entries.args[1])?));
                    }
                    _ => return self.unknown(child, "request"),
                }
            }
        }
        Ok(request)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Why `misleading` exists: the library ends a comment at characters
    /// that no editor shows as a line break. If this test fails after an
    /// update of the library, the list may need a new entry.
    #[test]
    fn the_library_ends_a_line_where_a_reader_sees_none() {
        for sign in [
            "\u{000b}", "\u{000c}", "\r", "\u{0085}", "\u{2028}", "\u{2029}",
        ] {
            let text = format!("// a comment{sign}hidden 1\n");
            let document = KdlDocument::parse_v2(&text).unwrap();
            assert_eq!(document.nodes().len(), 1, "{sign:?}");
            assert_eq!(document.nodes()[0].name().value(), "hidden");
            let error = from_str(&text).unwrap_err().to_string();
            assert!(
                error.contains("is not allowed in a policy"),
                "{sign:?} {error}"
            );
        }
        let error = from_str("schema-version 1\n/* \u{202e} */\n").unwrap_err();
        assert!(error.to_string().contains("U+202E"), "{error}");
    }

    use crate::formats::tests::full_policy;

    fn error_of(input: &str) -> (String, Option<u32>, Option<u32>) {
        match from_str(input) {
            Err(ConfigError::Invalid {
                message,
                line,
                column,
            }) => (message, line, column),
            other => panic!("expected an error, got {other:?}"),
        }
    }

    #[test]
    fn full_policy_round_trips() {
        let policy = full_policy();
        let text = to_string(&policy).unwrap();
        assert_eq!(from_str(&text), Ok(policy), "{text}");
    }

    #[test]
    fn an_aggregate_round_trips() {
        let text = "schema-version 1\nroute \"a\" {\n match path=\"/a\"\n \
                    upstream \"u\"\n on-engine-error \"fail-closed\"\n \
                    aggregate-response {\n timeout \"2s\"\n on-failure partial\n \
                    backend \"u\" path=\"/x\" key=\"x\" {\n forward-header \"X-Key\"\n }\n \
                    backend \"v\" path=\"/y\" key=\"y\"\n }\n}\n";
        let policy = from_str(text).unwrap();
        assert_eq!(from_str(&to_string(&policy).unwrap()), Ok(policy));
    }

    #[test]
    fn a_ws_message_block_round_trips() {
        let text = "schema-version 1\nroute \"a\" {\n match path=\"/a\"\n \
                    upstream \"u\"\n on-engine-error \"fail-closed\"\n \
                    ws-message {\n mode \"shadow\"\n max-frame-bytes 1024\n \
                    max-fragments 8\n deadline \"500ms\"\n rate 10\n \
                    on-uninspectable \"pass\"\n }\n}\n";
        let policy = from_str(text).unwrap();
        let ws = policy.routes[0].ws_message.as_ref().unwrap();
        assert_eq!(ws.mode, Mode::Shadow);
        assert_eq!(ws.max_frame_bytes, Some(1024));
        assert_eq!(ws.on_uninspectable, WsUninspectable::Pass);
        assert_eq!(from_str(&to_string(&policy).unwrap()), Ok(policy));
        // An empty block is still a block.
        let empty = text.replace(" mode \"shadow\"\n max-frame-bytes 1024\n \n max-fragments 8\n deadline \"500ms\"\n rate 10\n \n on-uninspectable \"pass\"\n ", "");
        let policy = from_str(&empty).unwrap();
        assert!(policy.routes[0].ws_message.is_some());
        assert_eq!(from_str(&to_string(&policy).unwrap()), Ok(policy));
    }

    #[test]
    fn hidden_blocks_cannot_take_the_parser_hostage() {
        let start = std::time::Instant::now();
        for unit in [
            "a /-{",
            "a /-\n{",
            "a /-/* { */{",
            "/-a {",
            "/-a {b\n",
            "/-a /-{",
            "a {;/-a {",
            "/-a \"}\" {",
            "\"\"\"\n/-a {\n",
        ] {
            let (message, line, _) = error_of(&unit.repeat(60));
            assert!(message.contains("behind /-"), "{unit:?}: {message}");
            assert!(line.is_some());
        }
        for long in ["/-", "/-{", "/-/*", "/-//-", "a /-b "] {
            let _ = hidden_block_past_limit(&long.repeat(100_000));
        }
        assert!(start.elapsed() < std::time::Duration::from_secs(2));
        // A few hidden blocks in a policy of common size, and any number of
        // hidden nodes and values without a block.
        let rule = "/-route \"a\" { b; }\n";
        let nodes = "schema-version 1\n".to_owned()
            + &"// padding\n".repeat(900)
            + &rule.repeat(8)
            + &"/-cidr-list \"a\" \"10.0.0.0/8\"\n".repeat(100);
        assert!(from_str(&nodes).is_ok(), "{:?}", from_str(&nodes));
    }

    #[test]
    fn a_dash_behind_a_slash_in_a_string_is_text() {
        // Such paths are common.
        let mut text = "schema-version 1\n".to_owned();
        for i in 0..40 {
            text += &format!(
                "// like /app{i}/-/jobs {{\nroute \"r{i}\" {{\n match path=\"/app{i}/-/jobs\"\n upstream \"app\"\n on-engine-error \"fail-closed\"\n}}\n"
            );
        }
        let policy = from_str(&text).unwrap();
        assert_eq!(policy.routes.len(), 40);
        assert!(format!("{:?}", policy.routes[7]).contains("/app7/-/jobs"));
        assert_eq!(from_str(&to_string(&policy).unwrap()), Ok(policy));
        // An error is still reported at its own place.
        let (_, line, _) = error_of(&(text.clone() + "route {"));
        assert_eq!(line, Some(text.lines().count() as u32 + 1));
        // Real hidden blocks cannot pretend to be in a string.
        let start = std::time::Instant::now();
        for unit in [
            "/* \" */ /-a {",
            "a #\"\"\"# /-{",
            "a \"\\\\\" /-{",
            "\"\"\"\n\" /-a {\n",
            "/-a \"/-\" {",
        ] {
            assert!(from_str(&unit.repeat(60)).is_err(), "{unit:?}");
        }
        assert!(start.elapsed() < std::time::Duration::from_secs(2));
    }

    #[test]
    fn edge_shapes_round_trip() {
        let mut policy = full_policy();
        let rule = &mut policy.rules[0];
        rule.when = Condition::Any(vec![
            Condition::All(vec![]),
            Condition::All(vec![Condition::Method(vec!["GET".into()])]),
            Condition::Any(vec![]),
            Condition::Json {
                pointer: "/n".into(),
                matcher: JsonMatch::Lt(0.5),
            },
            Condition::Json {
                pointer: "".into(),
                matcher: JsonMatch::Regex("a\"b\\c\n".into()),
            },
            Condition::Header {
                name: "x".into(),
                matcher: ValueMatch::Exact("true".into()),
            },
            Condition::Header {
                name: "x".into(),
                matcher: ValueMatch::Contains("#null 1 {}".into()),
            },
        ]);
        policy.routes[0].matcher.methods = vec!["GET".into(), "POST".into()];
        policy.routes[0].matcher.path = None;
        policy.routes[0].matcher.path_prefix = Some("/v1/".into());
        policy.routes[0].matcher.host = None;
        policy.routes[0].body = None;
        policy.routes[0].rules.clear();
        policy.routes[0].rate_limits.clear();

        let text = to_string(&policy).unwrap();
        assert_eq!(from_str(&text), Ok(policy), "{text}");
    }

    #[test]
    fn crs_settings_round_trip_in_every_format() {
        let text = r#"schema-version 1
crs "crs/report.json" mode="shadow" {
    max-bytes 2048
    max-inspect-time "10ms"
    on-incomplete "block" status=400
}
route "plain" {
    match path="/plain"
    upstream "app"
    on-engine-error "fail-closed"
}
route "exempt" {
    match path="/exempt"
    upstream "app"
    on-engine-error "fail-closed"
    crs "off"
}
route "app" {
    match path-prefix="/"
    upstream "app"
    on-engine-error "fail-closed"
    crs mode="shadow" {
        max-bytes 4096
        max-inspect-time "20ms"
        on-incomplete "pass"
        inspect-responses #true
    }
}
route "strict" {
    match path="/x"
    upstream "app"
    on-engine-error "fail-open"
    crs {
        max-bytes 1
        max-inspect-time "1s"
        on-incomplete "block" status=400
    }
}
"#;
        let policy = from_str(text).unwrap();
        assert_eq!(policy.crs.as_deref(), Some("crs/report.json"));
        let default = policy.crs_default.as_ref().unwrap();
        assert_eq!((default.mode, default.max_bytes), (Mode::Shadow, 2048));
        assert!(policy.routes[0].crs.is_none() && !policy.routes[0].crs_off);
        assert!(policy.routes[1].crs.is_none() && policy.routes[1].crs_off);
        let crs = policy.routes[2].crs.as_ref().unwrap();
        assert_eq!((crs.mode, crs.max_bytes), (Mode::Shadow, 4096));
        assert_eq!(crs.on_incomplete, BodyFailure::Pass);
        assert!(crs.inspect_responses);
        assert!(!policy.routes[3].crs.as_ref().unwrap().inspect_responses);
        assert_eq!(policy.routes[3].crs.as_ref().unwrap().mode, Mode::Enforce);
        assert_eq!(from_str(&to_string(&policy).unwrap()), Ok(policy.clone()));
        let json = serde_json::to_string(&policy).unwrap();
        assert_eq!(serde_json::from_str::<Policy>(&json).unwrap(), policy);
        let toml = toml::to_string(&policy).unwrap();
        assert_eq!(toml::from_str::<Policy>(&toml).unwrap(), policy);

        for (broken, fragment) in [
            (text.replace("max-bytes 4096", ""), "max-bytes"),
            (
                text.replace("on-incomplete \"pass\"", "on-incomplete \"drop\""),
                "expected",
            ),
            (
                text.replace("max-bytes 1\n", "max-bytes 1\n        extra 1\n"),
                "extra",
            ),
            (format!("{text}crs \"again.json\"\n"), "more than once"),
            (text.replace("crs \"off\"", "crs \"on\""), "only \"off\""),
            (
                text.replace("crs \"off\"", "crs \"off\" mode=\"shadow\""),
                "only \"off\"",
            ),
            (text.replace("mode=\"shadow\"", "mode=\"off\""), "expected"),
        ] {
            let (message, _, _) = error_of(&broken);
            assert!(message.contains(fragment), "{message}");
        }
    }

    const BEHAVIOR: &str = r#"schema-version 1
behavior {
    mode "shadow"
    on-store-error "detect"
    on-error "route"
    signal "auth-failure-burst" window="5m" min-samples=10 weight=60
    signal "credential-stuffing" window="10m" min-samples=10 distinct=5 weight=80
    signal "enumeration" weight=50
    score "auth" half-life="10m" {
        stage enter=150 leave=50 {
            action "detect" reason="BHV_AUTH_SEEN"
        }
    }
    score "recon"
}
route "auth-login" {
    match path="/v1/auth/login"
    upstream "app"
    on-engine-error "fail-closed"
    behavior role="login" {
        account json="/username" lowercase=#true
        failure-status 401 403
    }
}
route "other" {
    match path-prefix="/"
    upstream "app"
    on-engine-error "fail-closed"
    behavior
}
"#;

    #[test]
    fn a_behavior_block_round_trips_in_every_format() {
        let policy = from_str(BEHAVIOR).unwrap();
        let block = policy.behavior.as_ref().unwrap();
        assert_eq!(block.mode, Some(Mode::Shadow));
        assert_eq!(block.on_store_error, BehaviorStoreError::Detect);
        assert_eq!(block.on_error, BehaviorError::Route);
        assert_eq!(block.signals.len(), 3);
        assert_eq!(block.signals[1].id, BehaviorSignalId::CredentialStuffing);
        assert_eq!(block.signals[1].window.as_deref(), Some("10m"));
        assert_eq!(block.signals[1].distinct, Some(5));
        let bare = &block.signals[2];
        assert_eq!((bare.window.as_ref(), bare.min_samples), (None, None));
        assert_eq!((bare.distinct, bare.weight), (None, 50));
        assert_eq!(block.scores[0].stages[0].enter, 150);
        assert_eq!(block.scores[0].stages[0].action.reason, "BHV_AUTH_SEEN");
        assert!(block.scores[1].half_life.is_none() && block.scores[1].stages.is_empty());
        let login = policy.routes[0].behavior.as_ref().unwrap();
        assert_eq!(login.role, BehaviorRole::Login);
        assert_eq!(login.account.as_ref().unwrap().json, "/username");
        assert!(login.account.as_ref().unwrap().lowercase);
        assert_eq!(login.failure_status, [401, 403]);
        assert_eq!(policy.routes[1].behavior, Some(RouteBehavior::default()));

        assert_eq!(from_str(&to_string(&policy).unwrap()), Ok(policy.clone()));
        let json = serde_json::to_string(&policy).unwrap();
        assert_eq!(serde_json::from_str::<Policy>(&json).unwrap(), policy);
        let toml = toml::to_string(&policy).unwrap();
        assert_eq!(toml::from_str::<Policy>(&toml).unwrap(), policy);
    }

    #[test]
    fn a_behavior_block_has_its_defaults_and_can_be_empty() {
        let policy = from_str("schema-version 1\nbehavior {\n}\n").unwrap();
        assert_eq!(policy.behavior, Some(Behavior::default()));
        let block = policy.behavior.as_ref().unwrap();
        assert_eq!(block.mode, None);
        assert_eq!(block.on_store_error, BehaviorStoreError::Local);
        assert_eq!(block.on_error, BehaviorError::Allow);
        assert_eq!(RouteBehavior::default().role, BehaviorRole::Api);
        assert_eq!(from_str(&to_string(&policy).unwrap()), Ok(policy.clone()));
        let json = r#"{"schema-version":1,"behavior":{}}"#;
        assert_eq!(serde_json::from_str::<Policy>(json).unwrap(), policy);
        // Without the block the written forms do not mention it.
        let plain = from_str("schema-version 1\n").unwrap();
        assert!(!to_string(&plain).unwrap().contains("behavior"));
        assert!(!serde_json::to_string(&plain).unwrap().contains("behavior"));
    }

    #[test]
    fn a_behavior_block_refuses_what_it_does_not_know() {
        for (from, to, fragment) in [
            ("mode \"shadow\"", "mode \"monitor\"", "unknown mode"),
            (
                "mode \"shadow\"",
                "mode \"shadow\"\n mode \"shadow\"",
                "more than once",
            ),
            ("mode \"shadow\"", "mode \"shadow\" 1", "argument"),
            ("mode \"shadow\"", "cells 4096", "unknown node `cells`"),
            ("mode \"shadow\"", "idle \"1h\"", "unknown node `idle`"),
            (
                "on-store-error \"detect\"",
                "on-store-error \"block\"",
                "unknown on-store-error",
            ),
            (
                "on-error \"route\"",
                "on-error \"block\"",
                "unknown on-error",
            ),
            (
                "behavior {",
                "behavior mode=\"shadow\" {",
                "unknown property `mode`",
            ),
            ("\"enumeration\"", "\"low-and-slow\"", "unknown signal"),
            (
                "\"enumeration\"",
                "\"enumeration\" key=\"header\"",
                "unknown property `key`",
            ),
            (
                "\"enumeration\" weight=50",
                "\"enumeration\"",
                "missing `weight`",
            ),
            ("weight=50", "weight=50.5", "expected an integer"),
            ("weight=50", "weight=-1", "out of range"),
            ("weight=50", "weight=50 {\n}", "must not have a block"),
            ("window=\"5m\"", "window=300", "expected a string"),
            ("score \"recon\"", "score \"abuse\"", "unknown score"),
            (
                "score \"recon\"",
                "score \"recon\" {\n hold \"5m\"\n}",
                "unknown node `hold`",
            ),
            ("enter=150 ", "", "missing `enter`"),
            (
                "leave=50",
                "leave=50 hold=\"5m\"",
                "unknown property `hold`",
            ),
            (
                "action \"detect\"",
                "action \"block\"",
                "unknown behavior action",
            ),
            (
                "action \"detect\"",
                "action \"challenge\"",
                "unknown behavior action",
            ),
            (" reason=\"BHV_AUTH_SEEN\"", "", "missing `reason`"),
            (
                "action \"detect\" reason=\"BHV_AUTH_SEEN\"",
                "",
                "missing `action`",
            ),
            ("role=\"login\"", "role=\"device\"", "unknown role"),
            ("role=\"login\"", "\"login\"", "argument"),
            ("lowercase=#true", "hash=#false", "unknown property `hash`"),
            ("json=\"/username\" ", "", "missing `json`"),
            ("failure-status 401 403", "failure-status", "argument"),
            (
                "failure-status 401 403",
                "failure-status 70000",
                "out of range",
            ),
            (
                "failure-status 401 403",
                "key \"client-ip\"",
                "unknown node `key`",
            ),
            (
                "    behavior\n",
                "    behavior\n    behavior\n",
                "more than once",
            ),
        ] {
            assert!(BEHAVIOR.contains(from), "{from}");
            let (message, line, _) = error_of(&BEHAVIOR.replacen(from, to, 1));
            assert!(message.contains(fragment), "{to}: {message}");
            assert!(line.is_some(), "{to}");
        }
        let (message, _, _) = error_of(&format!("{BEHAVIOR}behavior {{\n}}\n"));
        assert!(message.contains("more than once"), "{message}");
        for json in [
            r#"{"schema-version":1,"behavior":{"cells":4096}}"#,
            r#"{"schema-version":1,"behavior":{"mode":"monitor"}}"#,
            r#"{"schema-version":1,"behavior":{"signals":[{"id":"enumeration"}]}}"#,
            r#"{"schema-version":1,"behavior":{"signals":[{"id":"mutation","weight":1}]}}"#,
            r#"{"schema-version":1,"behavior":{"signals":[{"id":"enumeration","weight":-1}]}}"#,
            r#"{"schema-version":1,"behavior":{"scores":[{"id":"auth","raw":true}]}}"#,
        ] {
            assert!(serde_json::from_str::<Policy>(json).is_err(), "{json}");
        }
        let toml = "schema-version = 1\n[behavior]\nretention = \"30d\"\n";
        assert!(toml::from_str::<Policy>(toml).is_err());
    }

    /// Arbitrary text in and around the block gives a policy or an error,
    /// never a panic, and a policy that parses is written back the same.
    #[test]
    fn no_edit_of_a_behavior_block_panics_the_parser() {
        const PIECES: [&str; 24] = [
            "{",
            "}",
            "\"",
            "=",
            " ",
            "\n",
            "#true",
            "-1",
            "0",
            "70000",
            "99999999999999999999",
            "behavior",
            "signal",
            "score",
            "stage",
            "action",
            "mode",
            "weight=",
            "window=",
            "\"enumeration\"",
            "\"detect\"",
            "/-",
            "(u8)",
            "\u{e9}",
        ];
        let mut state = 51u64;
        let mut next = move |bound: usize| {
            // SplitMix64.
            state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            ((z ^ (z >> 31)) % bound as u64) as usize
        };
        let (mut parsed, rounds) = (0, 500);
        for _ in 0..rounds {
            let mut text = BEHAVIOR.to_string();
            for _ in 0..=next(3) {
                let mut at = next(text.len().max(1)).min(text.len());
                while !text.is_char_boundary(at) {
                    at -= 1;
                }
                match next(3) {
                    0 => text.insert_str(at, PIECES[next(PIECES.len())]),
                    1 => {
                        let mut end = (at + 1 + next(12)).min(text.len());
                        while !text.is_char_boundary(end) {
                            end += 1;
                        }
                        text.replace_range(at..end, "");
                    }
                    _ => text.truncate(at),
                }
            }
            if let Ok(policy) = from_str(&text) {
                parsed += 1;
                assert_eq!(from_str(&to_string(&policy).unwrap()), Ok(policy), "{text}");
            }
        }
        // Both outcomes are exercised.
        assert!(parsed > rounds / 100 && parsed < rounds, "{parsed}");
    }

    const FLOW: &str = r#"schema-version 1
flow "checkout" {
    mode "shadow"
    bind "subject"
    carrier "header"
    expires "15m"
    reject status=409
    step "start" route="checkout-start"
    step "express" route="checkout-express" {
        at 80 240
    }
    step "confirm" route="checkout-confirm" {
        after "start"
        after "express"
        at 320 120
    }
    step "submit" route="checkout-submit" { after "start" "confirm"; once; end; success 200 201 }
}
flow "reset" {
    mode "enforce"
    expires "10s"
    step "ask" route="reset-ask"
}
"#;

    #[test]
    fn a_flow_round_trips_in_every_format() {
        let policy = from_str(FLOW).unwrap();
        assert_eq!(policy.flows.len(), 2);
        let flow = &policy.flows[0];
        assert_eq!((flow.id.as_str(), flow.mode), ("checkout", Mode::Shadow));
        assert_eq!(flow.bind, FlowBind::Subject);
        assert_eq!(flow.carrier, FlowCarrier::Header);
        assert_eq!(flow.expires, "15m");
        assert_eq!(flow.reject, Some(FlowReject { status: 409 }));
        assert_eq!(flow.steps.len(), 4);
        let start = &flow.steps[0];
        assert_eq!(
            (start.id.as_str(), start.route.as_str()),
            ("start", "checkout-start")
        );
        assert!(start.after.is_empty() && !start.once && !start.end);
        assert!(start.success.is_empty() && start.at.is_none());
        assert_eq!(flow.steps[1].at, Some([80, 240]));
        assert_eq!(flow.steps[2].after, [["start"], ["express"]]);
        let submit = &flow.steps[3];
        assert_eq!(submit.after, [["start", "confirm"]]);
        assert!(submit.once && submit.end);
        assert_eq!(submit.success, [200, 201]);

        assert_eq!(from_str(&to_string(&policy).unwrap()), Ok(policy.clone()));
        let json = serde_json::to_string(&policy).unwrap();
        assert_eq!(serde_json::from_str::<Policy>(&json).unwrap(), policy);
        let toml = toml::to_string(&policy).unwrap();
        assert_eq!(toml::from_str::<Policy>(&toml).unwrap(), policy);
    }

    #[test]
    fn a_flow_has_its_defaults_and_serializes_as_the_contract_says() {
        let policy = from_str(FLOW).unwrap();
        let flow = &policy.flows[1];
        assert_eq!(flow.bind, FlowBind::Ticket);
        assert_eq!(flow.carrier, FlowCarrier::Cookie);
        assert_eq!(flow.reject, None);
        // The defaults are written out in JSON, which is what the admin
        // role answers, and left out of KDL.
        assert_eq!(
            serde_json::to_string(flow).unwrap(),
            r#"{"id":"reset","mode":"enforce","bind":"ticket","carrier":"cookie","expires":"10s","steps":[{"id":"ask","route":"reset-ask","once":false,"end":false}]}"#
        );
        let written = to_string(&policy).unwrap();
        let reset = &written[written.rfind("flow").unwrap()..];
        assert!(
            !reset.contains("bind") && !reset.contains("carrier"),
            "{reset}"
        );
        assert!(
            !reset.contains("reject") && !reset.contains("once"),
            "{reset}"
        );
        let json = r#"{"schema-version":1,"flows":[{"id":"reset","mode":"enforce","expires":"10s","steps":[{"id":"ask","route":"reset-ask"}]}]}"#;
        assert_eq!(
            serde_json::from_str::<Policy>(json).unwrap().flows[0],
            *flow
        );
        // An empty block of a step is a step without children.
        let braces = FLOW.replacen("route=\"reset-ask\"", "route=\"reset-ask\" {\n}", 1);
        assert_eq!(from_str(&braces), Ok(policy));
        // Without a flow the written forms do not mention one.
        let plain = from_str("schema-version 1\n").unwrap();
        assert!(!to_string(&plain).unwrap().contains("flow"));
        assert!(!serde_json::to_string(&plain).unwrap().contains("flow"));
        assert!(!toml::to_string(&plain).unwrap().contains("flow"));
    }

    #[test]
    fn a_flow_refuses_what_it_does_not_know() {
        for (from, to, fragment) in [
            ("mode \"shadow\"", "mode \"monitor\"", "unknown mode"),
            ("mode \"shadow\"", "mode \"Shadow\"", "unknown mode"),
            ("mode \"shadow\"", "mode shadow enforce", "argument"),
            ("mode \"shadow\"", "mode", "argument"),
            ("mode \"shadow\"", "mode 1", "expected a string"),
            (
                "mode \"shadow\"",
                "mode \"shadow\" {\n}",
                "must not have a block",
            ),
            ("    mode \"shadow\"\n", "", "`flow` is missing `mode`"),
            (
                "mode \"shadow\"",
                "mode \"shadow\"\n mode \"enforce\"",
                "`mode` is set more than once",
            ),
            ("bind \"subject\"", "bind \"session\"", "unknown bind"),
            (
                "bind \"subject\"",
                "bind \"subject\"\n bind \"ticket\"",
                "`bind` is set more than once",
            ),
            ("carrier \"header\"", "carrier \"query\"", "unknown carrier"),
            (
                "carrier \"header\"",
                "carrier \"header\"\n carrier \"cookie\"",
                "`carrier` is set more than once",
            ),
            (
                "carrier \"header\"",
                "carrier \"header\" name=\"x\"",
                "unknown property `name`",
            ),
            ("    expires \"15m\"\n", "", "`flow` is missing `expires`"),
            ("expires \"15m\"", "expires 900", "expected a string"),
            ("expires \"15m\"", "expires \"15m\" \"1h\"", "argument"),
            (
                "expires \"15m\"",
                "expires \"15m\"\n expires \"1h\"",
                "`expires` is set more than once",
            ),
            (
                "reject status=409",
                "reject",
                "`reject` is missing `status`",
            ),
            ("reject status=409", "reject 409", "argument"),
            (
                "reject status=409",
                "reject status=\"409\"",
                "expected an integer",
            ),
            ("reject status=409", "reject status=70000", "out of range"),
            ("reject status=409", "reject status=-1", "out of range"),
            (
                "reject status=409",
                "reject status=409 body=\"no\"",
                "unknown property `body`",
            ),
            (
                "reject status=409",
                "reject status=409\n reject status=403",
                "`reject` is set more than once",
            ),
            (
                "reject status=409",
                "idle \"5m\"",
                "unknown node `idle` in `flow`",
            ),
            ("flow \"checkout\" {", "flow {", "argument"),
            (
                "flow \"checkout\" {",
                "flow \"checkout\" \"again\" {",
                "argument",
            ),
            ("flow \"checkout\" {", "flow 7 {", "expected a string"),
            (
                "flow \"checkout\" {",
                "flow \"checkout\" mode=\"shadow\" {",
                "unknown property `mode`",
            ),
            (
                "flow \"checkout\" {",
                "(v1)flow \"checkout\" {",
                "type annotation",
            ),
            (
                "flow \"checkout\" {",
                "flow (id)\"checkout\" {",
                "type annotation",
            ),
            ("step \"start\" route", "step route", "argument"),
            (
                "step \"start\" route",
                "step \"start\" \"again\" route",
                "argument",
            ),
            (" route=\"checkout-start\"", "", "`step` is missing `route`"),
            ("route=\"checkout-start\"", "route=7", "expected a string"),
            (
                "route=\"checkout-start\"",
                "route=\"checkout-start\" route=\"other\"",
                "more than once",
            ),
            (
                "route=\"checkout-start\"",
                "route=\"checkout-start\" method=\"POST\"",
                "unknown property `method`",
            ),
            ("after \"express\"", "after", "argument"),
            ("after \"express\"", "after 1", "expected a string"),
            (
                "after \"express\"",
                "after \"express\" any=#true",
                "unknown property `any`",
            ),
            (
                "after \"express\"",
                "after \"express\" {\n}",
                "must not have a block",
            ),
            (
                "after \"express\"",
                "before \"express\"",
                "unknown node `before` in `step`",
            ),
            ("once;", "once #true;", "argument"),
            ("once;", "once; once;", "`once` is set more than once"),
            ("once;", "once {\n};", "must not have a block"),
            ("end;", "end \"journey\";", "argument"),
            ("end;", "end; end;", "`end` is set more than once"),
            ("end;", "(flag)end;", "type annotation"),
            ("success 200 201", "success", "argument"),
            ("success 200 201", "success \"200\"", "expected an integer"),
            ("success 200 201", "success 200.5", "expected an integer"),
            ("success 200 201", "success 70000", "out of range"),
            ("success 200 201", "success -200", "out of range"),
            ("success 200 201", "success (u16)200", "type annotation"),
            (
                "success 200 201",
                "success 200; success 201",
                "`success` is set more than once",
            ),
            ("at 80 240", "at 80", "argument"),
            ("at 80 240", "at 80 240 3", "argument"),
            ("at 80 240", "at -1 240", "out of range"),
            ("at 80 240", "at 80 70000", "out of range"),
            ("at 80 240", "at 80.5 240", "expected an integer"),
            ("at 80 240", "at x=80 y=240", "unknown property `x`"),
            (
                "at 80 240",
                "at 80 240\n at 1 2",
                "`at` is set more than once",
            ),
        ] {
            assert!(FLOW.contains(from), "{from}");
            let (message, line, _) = error_of(&FLOW.replacen(from, to, 1));
            assert!(message.contains(fragment), "{to}: {message}");
            assert!(line.is_some(), "{to}");
        }
        let (message, _, _) = error_of("schema-version 1\nflow \"a\"\n");
        assert!(message.contains("`flow` needs a block"), "{message}");
        let (message, _, _) = error_of("schema-version 1\nroute \"r\" {\n flow \"a\" {\n }\n}\n");
        assert!(message.contains("unknown node `flow`"), "{message}");
        for json in [
            r#"{"schema-version":1,"flows":[{"id":"a","expires":"1m","steps":[]}]}"#,
            r#"{"schema-version":1,"flows":[{"id":"a","mode":"shadow","steps":[]}]}"#,
            r#"{"schema-version":1,"flows":[{"id":"a","mode":"shadow","expires":"1m"}]}"#,
            r#"{"schema-version":1,"flows":[{"id":"a","mode":"monitor","expires":"1m","steps":[]}]}"#,
            r#"{"schema-version":1,"flows":[{"id":"a","mode":"shadow","expires":"1m","steps":[],"idle":"5m"}]}"#,
            r#"{"schema-version":1,"flows":[{"id":"a","mode":"shadow","expires":"1m","bind":"session","steps":[]}]}"#,
            r#"{"schema-version":1,"flows":[{"id":"a","mode":"shadow","expires":"1m","carrier":"query","steps":[]}]}"#,
            r#"{"schema-version":1,"flows":[{"id":"a","mode":"shadow","expires":"1m","reject":{},"steps":[]}]}"#,
            r#"{"schema-version":1,"flows":[{"id":"a","mode":"shadow","expires":"1m","reject":{"status":403,"body":"no"},"steps":[]}]}"#,
            r#"{"schema-version":1,"flows":[{"id":"a","mode":"shadow","expires":"1m","steps":[{"id":"s"}]}]}"#,
            r#"{"schema-version":1,"flows":[{"id":"a","mode":"shadow","expires":"1m","steps":[{"id":"s","route":"r","at":[1]}]}]}"#,
            r#"{"schema-version":1,"flows":[{"id":"a","mode":"shadow","expires":"1m","steps":[{"id":"s","route":"r","at":[1,2,3]}]}]}"#,
            r#"{"schema-version":1,"flows":[{"id":"a","mode":"shadow","expires":"1m","steps":[{"id":"s","route":"r","at":[-1,2]}]}]}"#,
            r#"{"schema-version":1,"flows":[{"id":"a","mode":"shadow","expires":"1m","steps":[{"id":"s","route":"r","success":[70000]}]}]}"#,
            r#"{"schema-version":1,"flows":[{"id":"a","mode":"shadow","expires":"1m","steps":[{"id":"s","route":"r","after":["t"]}]}]}"#,
            r#"{"schema-version":1,"flows":[{"id":"a","mode":"shadow","expires":"1m","steps":[{"id":"s","route":"r","once":1}]}]}"#,
            r#"{"schema-version":1,"flows":[{"id":"a","mode":"shadow","expires":"1m","steps":[{"id":"s","route":"r","method":"POST"}]}]}"#,
            r#"{"schema-version":1,"flows":{"id":"a"}}"#,
        ] {
            assert!(serde_json::from_str::<Policy>(json).is_err(), "{json}");
        }
        let toml = "schema-version = 1\n[[flows]]\nid = \"a\"\nmode = \"shadow\"\nexpires = \"1m\"\nsteps = []\nidle = \"5m\"\n";
        assert!(toml::from_str::<Policy>(toml).is_err());
    }

    /// Arbitrary text in and around a flow gives a policy or an error,
    /// never a panic, and a policy that parses is written back the same.
    #[test]
    fn no_edit_of_a_flow_panics_the_parser() {
        const PIECES: [&str; 26] = [
            "{",
            "}",
            "\"",
            "=",
            " ",
            "\n",
            ";",
            "#true",
            "-1",
            "0",
            "70000",
            "99999999999999999999",
            "flow",
            "step",
            "after",
            "once",
            "end",
            "success",
            "at",
            "mode",
            "route=",
            "status=",
            "\"start\"",
            "/-",
            "(u8)",
            "\u{e9}",
        ];
        let mut state = 60u64;
        let mut next = move |bound: usize| {
            // SplitMix64.
            state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            ((z ^ (z >> 31)) % bound as u64) as usize
        };
        let (mut parsed, rounds) = (0, 500);
        for _ in 0..rounds {
            let mut text = FLOW.to_string();
            for _ in 0..=next(3) {
                let mut at = next(text.len().max(1)).min(text.len());
                while !text.is_char_boundary(at) {
                    at -= 1;
                }
                match next(3) {
                    0 => text.insert_str(at, PIECES[next(PIECES.len())]),
                    1 => {
                        let mut end = (at + 1 + next(12)).min(text.len());
                        while !text.is_char_boundary(end) {
                            end += 1;
                        }
                        text.replace_range(at..end, "");
                    }
                    _ => text.truncate(at),
                }
            }
            if let Ok(policy) = from_str(&text) {
                parsed += 1;
                assert_eq!(
                    from_str(&to_string(&policy).unwrap()),
                    Ok(policy.clone()),
                    "{text}"
                );
                for format in [crate::Format::Json, crate::Format::Toml] {
                    let written = crate::formats::serialize(format, &policy).unwrap();
                    assert_eq!(
                        crate::formats::parse(format, &written),
                        Ok(policy.clone()),
                        "{text}"
                    );
                }
            }
        }
        // Both outcomes are exercised.
        assert!(parsed > rounds / 100 && parsed < rounds, "{parsed}");
    }

    #[test]
    fn crs_levels_round_trip_and_default_to_the_first() {
        let text = r#"schema-version 1
crs "crs/report.json" {
    max-bytes 2048
    max-inspect-time "10ms"
    on-incomplete "block" status=400
    detection-level 2
}
route "strict" {
    match path="/x"
    upstream "app"
    on-engine-error "fail-closed"
    crs {
        max-bytes 1
        max-inspect-time "1s"
        on-incomplete "pass"
        detection-level 4
        blocking-level 3
    }
}
"#;
        let policy = from_str(text).unwrap();
        let levels = |crs: &Crs| (crs.detection_level, crs.blocking_level);
        assert_eq!(levels(policy.crs_default.as_ref().unwrap()), (2, 1));
        assert_eq!(levels(policy.routes[0].crs.as_ref().unwrap()), (4, 3));
        let written = to_string(&policy).unwrap();
        assert_eq!(written.matches("detection-level").count(), 2);
        assert_eq!(written.matches("blocking-level").count(), 1);
        assert_eq!(from_str(&written), Ok(policy.clone()));
        let json = serde_json::to_string(&policy).unwrap();
        assert!(json.contains(r#""detection-level":2"#) && json.contains(r#""blocking-level":3"#));
        assert_eq!(serde_json::from_str::<Policy>(&json).unwrap(), policy);
        let toml = toml::to_string(&policy).unwrap();
        assert_eq!(toml::from_str::<Policy>(&toml).unwrap(), policy);

        // A policy that names no level is at level 1 and is written as before.
        let plain = text
            .replace("        detection-level 4\n        blocking-level 3\n", "")
            .replace("    detection-level 2\n", "");
        let policy = from_str(&plain).unwrap();
        assert_eq!(levels(policy.crs_default.as_ref().unwrap()), (1, 1));
        assert_eq!(levels(policy.routes[0].crs.as_ref().unwrap()), (1, 1));
        assert!(!to_string(&policy).unwrap().contains("level"));
        assert!(!serde_json::to_string(&policy).unwrap().contains("level"));

        // A value that is not a small whole number is refused where it is read.
        for (broken, fragment) in [
            (
                text.replace("detection-level 4", "detection-level 256"),
                "out of range",
            ),
            (
                text.replace("detection-level 4", "detection-level -1"),
                "out of range",
            ),
            (
                text.replace("detection-level 4", "detection-level \"4\""),
                "expected an integer",
            ),
            (
                text.replace("blocking-level 3", "blocking-level 2.5"),
                "expected an integer",
            ),
            (
                text.replace("blocking-level 3", "blocking-level"),
                "blocking-level",
            ),
            (
                text.replace(
                    "blocking-level 3",
                    "blocking-level 3\n        blocking-level 3",
                ),
                "more than once",
            ),
        ] {
            let (message, _, _) = error_of(&broken);
            assert!(message.contains(fragment), "{message}");
        }
        let json = json.replace(r#""blocking-level":3"#, r#""blocking-level":300"#);
        assert!(serde_json::from_str::<Policy>(&json).is_err());
    }

    #[test]
    fn minimal_document() {
        assert_eq!(
            from_str("schema-version 1\n"),
            Ok(Policy {
                schema_version: 1,
                ..Policy::default()
            })
        );
    }

    #[test]
    fn several_conditions_under_when_mean_all() {
        let input = r#"
schema-version 1
rule "r" {
    when {
        path prefix="/admin"
        not { country "ID" "SG" }
    }
    action "block" status=403 reason="ADMIN"
}
"#;
        let policy = from_str(input).unwrap();
        assert_eq!(
            policy.rules[0].when,
            Condition::All(vec![
                Condition::Path(StrMatch::Prefix("/admin".into())),
                Condition::Not(Box::new(Condition::Country(vec!["ID".into(), "SG".into()]))),
            ])
        );
        assert_eq!(policy.rules[0].mode, Mode::Enforce);
    }

    #[test]
    fn missing_schema_version_is_an_error() {
        let (message, line, _) = error_of("");
        assert!(message.contains("schema-version"), "{message}");
        assert_eq!(line, None);
    }

    #[test]
    fn syntax_error_has_a_position() {
        let (_, line, column) = error_of("schema-version 1\nroute \"a\" {\n");
        assert!(line.is_some() && column.is_some());
    }

    #[test]
    fn kdl_version_1_syntax_is_rejected() {
        // Bare `true` is KDL 1 syntax. KDL 2 writes it as `#true`.
        let input = "schema-version 1\ntrust {\n  ingress \"a\" {\n    peer-cidrs \"192.0.2.0/24\"\n    mtls-required true\n    client-ip header=\"x\"\n  }\n}\n";
        assert!(from_str(input).is_err());
    }

    #[test]
    fn strictness() {
        let cases: [(&str, &str, u32); 14] = [
            (
                "schema-version 1\nsurprise 1\n",
                "unknown top-level node",
                2,
            ),
            ("schema-version 1\nschema-version 1\n", "more than once", 2),
            ("schema-version \"1\"\n", "expected an integer", 1),
            ("schema-version 1 2\n", "argument", 1),
            ("schema-version -1\n", "out of range", 1),
            ("schema-version (u8)1\n", "type annotation", 1),
            (
                "schema-version 1\nrule \"r\" colour=\"red\" {\n}\n",
                "unknown property `colour`",
                2,
            ),
            (
                "schema-version 1\nrule \"r\" {\n  when { path prefix=\"/a\" }\n}\n",
                "missing `action`",
                2,
            ),
            (
                "schema-version 1\nrule \"r\" {\n  when { path prefix=\"/a\" suffix=\"b\" }\n  action \"block\" status=403 reason=\"X\"\n}\n",
                "exactly one operator",
                3,
            ),
            (
                "schema-version 1\nrule \"r\" {\n  when { teapot \"x\" }\n  action \"block\" status=403 reason=\"X\"\n}\n",
                "unknown condition `teapot`",
                3,
            ),
            (
                "schema-version 1\nrule \"r\" {\n  when { header \"a\" present=#false }\n  action \"block\" status=403 reason=\"X\"\n}\n",
                "only be #true",
                3,
            ),
            (
                "schema-version 1\nrule \"r\" {\n  when { not { ip \"a\"; ip \"b\" } }\n  action \"block\" status=403 reason=\"X\"\n}\n",
                "exactly one condition",
                3,
            ),
            (
                "schema-version 1\nrule \"r\" {\n  when { ip \"a\" }\n  action \"explode\" reason=\"X\"\n}\n",
                "expected \"block\"",
                4,
            ),
            (
                "schema-version 1\nrule \"r\" {\n  when { ip \"a\" }\n  action \"block\" status=99999 reason=\"X\"\n}\n",
                "out of range",
                4,
            ),
        ];
        for (input, fragment, expected_line) in cases {
            let (message, line, column) = error_of(input);
            assert!(message.contains(fragment), "{input}\n-> {message}");
            assert_eq!(line, Some(expected_line), "{input}\n-> {message}");
            assert!(column.is_some(), "{input}");
        }
    }

    #[test]
    fn duplicate_property_is_an_error() {
        let input = "schema-version 1\nrule \"r\" mode=\"shadow\" mode=\"enforce\" {\n  when { ip \"a\" }\n  action \"block\" status=403 reason=\"X\"\n}\n";
        let (message, line, _) = error_of(input);
        assert!(message.contains("more than once"), "{message}");
        assert_eq!(line, Some(2));
    }

    #[test]
    fn key_parts_are_checked() {
        let limit = |key: &str| {
            format!(
                "schema-version 1\nroute \"a\" {{\n  match path=\"/\"\n  upstream \"u\"\n  on-engine-error \"fail-open\"\n  rate-limit \"l\" {{\n    {key}\n    limit 1 per=\"1s\"\n    scope \"local\"\n    on-store-error \"local\"\n    action \"block\" status=429 reason=\"X\"\n  }}\n}}\n"
            )
        };
        assert!(from_str(&limit("key \"client-ip\"")).is_ok());
        for (key, fragment) in [
            ("key \"client-ip\" \"extra\"", "no second argument"),
            ("key \"client-ip\" hash=#true", "does not apply"),
            ("key \"client-prefix\" v4=24", "needs `v4` and `v6`"),
            ("key \"header\"", "needs a header name"),
            ("key \"json\"", "needs a JSON Pointer"),
            ("key \"cookie\" \"sid\"", "unknown key kind"),
        ] {
            let (message, line, _) = error_of(&limit(key));
            assert!(message.contains(fragment), "{key} -> {message}");
            assert_eq!(line, Some(7), "{key}");
        }
    }
}
