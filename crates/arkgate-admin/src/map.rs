//! The traffic map: where requests come from and where they go, as a layered
//! graph. It reads the stored requests of the history, counts the paths
//! source, listener, domain, route and upstream, and folds what is too much
//! into "other". No client address, path or header is in the answer. See

use crate::{
    Result,
    history::{Filter, History, Hit, Query},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::HashMap;

/// Most nodes in a layer. The rest is one node "other".
pub const MAX_PER_LAYER: usize = 40;
/// Different paths that are told apart. The rest is one path of "other".
const MAX_PATHS: usize = 20_000;
/// Different reasons that a path or a link keeps. The rest is "other".
const MAX_REASONS: usize = 8;
const MAX_LINK_REASONS: usize = 16;
/// Different countries that the world list holds.
const MAX_COUNTRIES: usize = 300;
/// Longest label of a node, in characters.
const MAX_LABEL: usize = 80;
const MAX_FILTERS: usize = 20;
const OTHER: &str = "(other)";
const UNKNOWN: &str = "(unknown)";
/// The layers from the client to the upstream.
const LAYERS: [&str; 5] = ["source", "listener", "domain", "route", "upstream"];

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum Sources {
    #[default]
    Country,
    Network,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum Layer {
    Source,
    Listener,
    Domain,
    Route,
    Upstream,
}

impl Layer {
    fn index(self) -> usize {
        match self {
            Self::Source => 0,
            Self::Listener => 1,
            Self::Domain => 2,
            Self::Route => 3,
            Self::Upstream => 4,
        }
    }
}

/// Keeps only the requests that pass through one node.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Through {
    layer: Layer,
    label: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Ask {
    /// As in the analytics: the last seconds, or a start and an optional end.
    last: Option<u64>,
    from: Option<u64>,
    to: Option<u64>,
    filters: Vec<Filter>,
    sources: Sources,
    /// Count only the requests that were not allowed.
    only_blocked: bool,
    through: Option<Through>,
}

#[derive(Default)]
struct Sum {
    requests: f64,
    blocked: f64,
    shadow: f64,
    errors: f64,
}

impl Sum {
    fn add(&mut self, other: &Sum) {
        self.requests += other.requests;
        self.blocked += other.blocked;
        self.shadow += other.shadow;
        self.errors += other.errors;
    }
    fn hit(hit: &Hit<'_>) -> Self {
        let blocked = hit.decision != "allow";
        Self {
            requests: hit.weight,
            blocked: if blocked { hit.weight } else { 0.0 },
            shadow: if hit.shadow { hit.weight } else { 0.0 },
            errors: if hit.error { hit.weight } else { 0.0 },
        }
    }
}

#[derive(Default)]
struct Path {
    sum: Sum,
    reasons: Vec<(String, f64)>,
}

impl Path {
    fn add(&mut self, hit: &Hit<'_>) {
        self.sum.add(&Sum::hit(hit));
        // A reason belongs to a request that a rule acted on or would have.
        if hit.decision == "allow" && !hit.shadow {
            return;
        }
        let name = cut(hit.reason, 64);
        if let Some(found) = self.reasons.iter_mut().find(|(n, _)| *n == name) {
            found.1 += hit.weight;
        } else if self.reasons.len() < MAX_REASONS {
            self.reasons.push((name, hit.weight));
        } else if let Some(last) = self.reasons.last_mut() {
            // The table is full: the smallest share would be lost, so the
            // last entry stands for the rest.
            last.1 += hit.weight;
        }
    }
}

#[derive(Default)]
struct Link {
    sum: Sum,
    reasons: HashMap<String, f64>,
}

#[derive(Default)]
struct Country {
    sum: Sum,
}

fn cut(text: &str, most: usize) -> String {
    text.chars().take(most).collect()
}

/// A country code is two letters. Anything else is not a country.
fn country_of(text: Option<&str>) -> Option<String> {
    let text = text?;
    (text.len() == 2 && text.bytes().all(|b| b.is_ascii_alphabetic()))
        .then(|| text.to_ascii_uppercase())
}

fn label(text: Option<&str>) -> String {
    match text.map(str::trim).filter(|t| !t.is_empty()) {
        Some(text) => cut(text, MAX_LABEL),
        None => UNKNOWN.to_owned(),
    }
}

/// The five labels of a request, from the client to the upstream.
fn labels(hit: &Hit<'_>, sources: Sources) -> [String; 5] {
    let source = match sources {
        Sources::Country => country_of(hit.country).unwrap_or_else(|| UNKNOWN.into()),
        Sources::Network => hit
            .asn
            .map_or_else(|| UNKNOWN.to_owned(), |asn| format!("AS{asn}")),
    };
    let mode = hit.mode.filter(|m| !m.is_empty()).unwrap_or("unknown");
    let listener = match hit.ingress.filter(|i| !i.is_empty()) {
        Some(ingress) => cut(&format!("{mode} / {ingress}"), MAX_LABEL),
        None => cut(mode, MAX_LABEL),
    };
    let upstream = match (hit.decision, hit.upstream.filter(|u| !u.is_empty())) {
        ("divert", _) => "(decoy)".to_owned(),
        (_, Some(name)) => cut(name, MAX_LABEL),
        ("allow", None) => "(route upstream)".to_owned(),
        ("respond", None) => "(answered locally)".to_owned(),
        _ => "(not sent)".to_owned(),
    };
    [
        source,
        listener,
        label(hit.host),
        label(hit.route),
        upstream,
    ]
}

fn whole(value: f64) -> u64 {
    if value.is_finite() && value > 0.0 {
        value.round() as u64
    } else {
        0
    }
}

fn counts(sum: &Sum) -> Value {
    json!({
        "requests": whole(sum.requests),
        "blocked": whole(sum.blocked),
        "shadow": whole(sum.shadow),
        "errors": whole(sum.errors),
    })
}

/// Answers a question. The outer error is a mistake in the question.
pub fn answer(
    history: &History,
    ask: &Ask,
    now: u64,
) -> std::result::Result<Result<Value>, String> {
    if ask.filters.len() > MAX_FILTERS {
        return Err(format!(
            "At most {MAX_FILTERS} filters work at the same time."
        ));
    }
    if let Some(through) = &ask.through
        && (through.label.is_empty() || through.label.chars().count() > MAX_LABEL)
    {
        return Err("A node label has 1 to 80 characters.".into());
    }
    let query = Query::for_map(ask.last, ask.from, ask.to, ask.filters.clone());
    let plan = history.plan(&query, now)?;
    Ok(read(history, &plan, ask))
}

fn read(history: &History, plan: &crate::history::Plan, ask: &Ask) -> Result<Value> {
    let mut paths: HashMap<[String; 5], Path> = HashMap::new();
    let mut countries: HashMap<String, Country> = HashMap::new();
    let mut unknown = Sum::default();
    let mut capped = false;
    let through = ask.through.as_ref().filter(|t| t.label != OTHER);
    let blocked_only = ask.only_blocked;
    let sources = ask.sources;
    let (total, stored) = history.walk(plan, |hit| {
        if blocked_only && hit.decision == "allow" {
            return;
        }
        let mut names = labels(hit, sources);
        if let Some(through) = through
            && names[through.layer.index()] != through.label
        {
            return;
        }
        match country_of(hit.country) {
            Some(code) => {
                if countries.contains_key(&code) || countries.len() < MAX_COUNTRIES {
                    countries.entry(code).or_default().sum.add(&Sum::hit(hit));
                }
            }
            None => unknown.add(&Sum::hit(hit)),
        }
        if !paths.contains_key(&names) && paths.len() >= MAX_PATHS {
            capped = true;
            names = std::array::from_fn(|_| OTHER.to_owned());
        }
        paths.entry(names).or_default().add(hit);
    })?;

    // The busiest labels of each layer stay, the rest becomes one node.
    let mut kept: Vec<HashMap<String, f64>> = Vec::new();
    for layer in 0..LAYERS.len() {
        let mut sums: HashMap<&str, f64> = HashMap::new();
        for (names, path) in &paths {
            *sums.entry(names[layer].as_str()).or_default() += path.sum.requests;
        }
        let mut ranked: Vec<(&str, f64)> = sums.into_iter().collect();
        ranked.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(b.0)));
        let keep: HashMap<String, f64> = ranked
            .into_iter()
            .filter(|(name, _)| *name != OTHER)
            .take(MAX_PER_LAYER)
            .map(|(name, sum)| (name.to_owned(), sum))
            .collect();
        kept.push(keep);
    }
    let fold = |layer: usize, name: &str| -> String {
        if kept[layer].contains_key(name) {
            name.to_owned()
        } else {
            OTHER.to_owned()
        }
    };

    let mut nodes: Vec<HashMap<String, Sum>> = (0..LAYERS.len()).map(|_| HashMap::new()).collect();
    let mut links: Vec<HashMap<(String, String), Link>> =
        (0..LAYERS.len() - 1).map(|_| HashMap::new()).collect();
    for (names, path) in &paths {
        let folded: Vec<String> = (0..LAYERS.len()).map(|l| fold(l, &names[l])).collect();
        for (layer, name) in folded.iter().enumerate() {
            nodes[layer].entry(name.clone()).or_default().add(&path.sum);
        }
        for layer in 0..LAYERS.len() - 1 {
            let key = (folded[layer].clone(), folded[layer + 1].clone());
            let link = links[layer].entry(key).or_default();
            link.sum.add(&path.sum);
            for (reason, weight) in &path.reasons {
                if link.reasons.contains_key(reason) || link.reasons.len() < MAX_LINK_REASONS {
                    *link.reasons.entry(reason.clone()).or_default() += weight;
                }
            }
        }
    }

    let mut node_list = Vec::new();
    for (layer, found) in nodes.iter().enumerate() {
        let mut all: Vec<(&String, &Sum)> = found.iter().collect();
        // Busiest first, "other" last.
        all.sort_by(|a, b| {
            (a.0 == OTHER)
                .cmp(&(b.0 == OTHER))
                .then_with(|| b.1.requests.total_cmp(&a.1.requests))
                .then_with(|| a.0.cmp(b.0))
        });
        for (name, sum) in all {
            let mut node = counts(sum);
            node["id"] = json!(format!("{}:{name}", LAYERS[layer]));
            node["layer"] = json!(LAYERS[layer]);
            node["label"] = json!(name);
            node["other"] = json!(name == OTHER);
            node["special"] = json!(name.starts_with('('));
            node_list.push(node);
        }
    }
    let mut link_list = Vec::new();
    for (layer, found) in links.iter().enumerate() {
        let mut all: Vec<(&(String, String), &Link)> = found.iter().collect();
        all.sort_by(|a, b| {
            b.1.sum
                .requests
                .total_cmp(&a.1.sum.requests)
                .then_with(|| a.0.cmp(b.0))
        });
        for ((from, to), link) in all {
            let top = link
                .reasons
                .iter()
                .max_by(|a, b| a.1.total_cmp(b.1).then_with(|| b.0.cmp(a.0)))
                .map(|(reason, _)| reason.clone());
            let mut item = counts(&link.sum);
            item["source"] = json!(format!("{}:{from}", LAYERS[layer]));
            item["target"] = json!(format!("{}:{to}", LAYERS[layer + 1]));
            item["reason"] = json!(top);
            link_list.push(item);
        }
    }

    let mut world: Vec<(&String, &Country)> = countries.iter().collect();
    world.sort_by(|a, b| {
        b.1.sum
            .requests
            .total_cmp(&a.1.sum.requests)
            .then_with(|| a.0.cmp(b.0))
    });
    let world: Vec<Value> = world
        .into_iter()
        .map(|(code, country)| {
            let mut item = counts(&country.sum);
            item["code"] = json!(code);
            item
        })
        .collect();

    Ok(json!({
        "from": plan_from(plan),
        "to": plan_to(plan),
        "total": total,
        "stored": stored,
        "sampled": total > stored,
        "degraded": capped,
        "capped": capped,
        "storage": "files",
        "sources": match ask.sources { Sources::Country => "country", Sources::Network => "network" },
        "only_blocked": ask.only_blocked,
        "layers": LAYERS,
        "max_per_layer": MAX_PER_LAYER,
        "nodes": node_list,
        "links": link_list,
        "countries": world,
        "unknown_country": counts(&unknown),
    }))
}

fn plan_from(plan: &crate::history::Plan) -> u64 {
    plan.from()
}

fn plan_to(plan: &crate::history::Plan) -> u64 {
    plan.to()
}
