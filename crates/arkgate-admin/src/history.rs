//! Requests of the past, for the analytics. One file per hour holds a sample
//! of them. Each line is an audit record with the number of requests that it
//! stands for, so that sums stay right when a busy hour is thinned out.

use crate::Result;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    borrow::Cow,
    cmp::Reverse,
    collections::{BTreeMap, HashMap, HashSet},
    fs::{self, File, OpenOptions},
    io::{BufRead, BufReader, BufWriter, Read, Seek, SeekFrom, Write},
    net::IpAddr,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::Mutex,
};

const HOUR: u64 = 3600;
/// Most lines of each kind, allowed and other, in a file of the last day.
const FULL: usize = 10_000;
/// The same for older files.
const OLD: usize = 200;
/// After this long a file is thinned out to `OLD`.
const RECENT: u64 = 25 * HOUR;
/// All files together. The oldest one goes first.
const MAX_BYTES: u64 = 512 << 20;
/// Different values that are told apart per field. The rest is one sum.
const MAX_VALUES: usize = 10_000;
const MAX_STEPS: u64 = 120;
const TOP: usize = 50;
pub const MAX_ROWS: usize = 1000;

pub mod sql;

/// Route, reason and decision of a group of requests.
pub type Group = (String, String, String);

/// The parts of a line that can be filtered and counted.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Seen {
    timestamp: u64,
    /// The number that the proxy gave the request: it counts up in each
    /// proxy, so it orders the requests of one second, which the files do
    /// not.
    #[serde(default)]
    request_id: u64,
    weight: Option<f64>,
    replica: Option<String>,
    method: Option<String>,
    protocol: Option<String>,
    host: Option<String>,
    path: Option<String>,
    user_agent: Option<String>,
    referer: Option<String>,
    origin: Option<String>,
    headers: Option<BTreeMap<String, String>>,
    country: Option<String>,
    asn: Option<u32>,
    /// The address lists with `report` that hold the client address.
    #[serde(default, deserialize_with = "lists_of")]
    lists: Vec<String>,
    route: Option<String>,
    /// The pool that served the request, and the ingress that sent it.
    upstream: Option<String>,
    ingress: Option<String>,
    peer: Option<String>,
    client: Option<String>,
    policy: Option<String>,
    mode: Option<String>,
    decision: String,
    reasons: Vec<String>,
    shadow_reasons: Vec<String>,
    matched: Vec<String>,
    score: Option<u32>,
    engine_us: u64,
    total_us: u64,
    status: u16,
    /// Requests that were stored before the proxies gave IDs have none.
    trace: Option<String>,
    /// The sequence flow record of a request on a route in a flow.
    #[serde(default, deserialize_with = "flow_of")]
    flow: Option<FlowSeen>,
    /// How many endpoints of the pool were tried, when more than one.
    #[serde(default, deserialize_with = "attempts_of")]
    attempts: Option<u8>,
    /// `open` or `half-open` when the breaker of the pool decided.
    #[serde(default, deserialize_with = "breaker_of")]
    breaker: Option<String>,
    /// The split that chose the pool, and the side that got the request.
    #[serde(default, deserialize_with = "split_of")]
    split: Option<SplitSeen>,
    /// What combined scoring knew about the client.
    #[serde(default, deserialize_with = "scoring_of")]
    scoring: Option<ScoringSeen>,
    /// What the proxy made of a request that said it was an agent.
    #[serde(default, deserialize_with = "agent_of")]
    agent: Option<AgentSeen>,
    /// A request for an object that its client was not given.
    #[serde(default, deserialize_with = "given_of")]
    given: Option<GivenSeen>,
    /// The shape of the connection of the request.
    #[serde(default, deserialize_with = "shape_of")]
    shape: Option<ShapeSeen>,
    /// What was found in the prompt of the request and in its answer,
    #[serde(default, deserialize_with = "prompt_of")]
    prompt: Vec<String>,
}

/// The signs of the record of a prompt: each is one of five words, and
/// nothing that a client wrote is taken from here.
fn prompt_of<'de, D>(deserializer: D) -> std::result::Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let Some(Value::Object(record)) = Option::<Value>::deserialize(deserializer)? else {
        return Ok(Vec::new());
    };
    let known = ["hidden", "turn", "varied", "over", "leaked"];
    let signs = record.get("signs").and_then(Value::as_array);
    let signs = signs.map(|signs| signs.iter().filter_map(Value::as_str));
    let signs = signs.map(|signs| signs.filter(|sign| known.contains(sign)));
    let signs = signs.map(|signs| signs.take(known.len()).map(str::to_owned).collect());
    Ok(signs.unwrap_or_default())
}

/// The parts of the record of a shape that the analytics count and
/// filter.
#[derive(Debug, Default)]
struct ShapeSeen {
    tls: Option<String>,
    h2: Option<String>,
    says: Option<String>,
    signs: Vec<String>,
}

/// The parts of the record of a given object that the analytics count
/// and filter.
#[derive(Debug, Default)]
struct GivenSeen {
    verdict: Option<String>,
    kind: Option<String>,
}

/// The parts of the agent record that the analytics count and filter.
#[derive(Debug, Default)]
struct AgentSeen {
    verdict: Option<String>,
    name: Option<String>,
}

/// The parts of the split record that the analytics count and filter.
#[derive(Debug, Default)]
struct SplitSeen {
    name: String,
    target: Option<String>,
}

/// The parts of the scoring record that the analytics count and filter.
#[derive(Debug, Default)]
struct ScoringSeen {
    mode: Option<String>,
    stage: Option<u8>,
    action: Option<String>,
}

/// The longest name of a pool, a split or a side that is taken from a line.
const MAX_NAME: usize = 64;
/// The most names of address lists that are taken from a line: a proxy has
/// at most this many lists.
const MAX_LISTS: usize = 8;
/// The most attempts and the highest stage that are taken from a line.
const MAX_ATTEMPTS: u64 = 32;
const MAX_STAGE: u64 = 16;

/// A name from a line: letters, digits and `- _ . :` up to `MAX_NAME`.
/// Anything else is dropped, and the request stays.
fn name_of(value: Option<&Value>) -> Option<&str> {
    let text = value?.as_str()?;
    let word = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':');
    (!text.is_empty() && text.len() <= MAX_NAME && text.bytes().all(word)).then_some(text)
}

/// The names of address lists in a line: at most `MAX_LISTS` valid names,
/// each once. Anything else is dropped, and the request stays.
fn lists_of<'de, D>(deserializer: D) -> std::result::Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = Option::<Value>::deserialize(deserializer)?;
    let mut found: Vec<String> = Vec::new();
    for item in value
        .as_ref()
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if found.len() >= MAX_LISTS {
            break;
        }
        if let Some(name) = name_of(Some(item))
            && !found.iter().any(|known| known == name)
        {
            found.push(name.to_owned());
        }
    }
    Ok(found)
}

fn attempts_of<'de, D>(deserializer: D) -> std::result::Result<Option<u8>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = Option::<Value>::deserialize(deserializer)?;
    let count = value.and_then(|v| v.as_u64());
    Ok(count
        .filter(|n| (1..=MAX_ATTEMPTS).contains(n))
        .map(|n| n as u8))
}

fn breaker_of<'de, D>(deserializer: D) -> std::result::Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = Option::<Value>::deserialize(deserializer)?;
    let known = |text: &&str| matches!(*text, "open" | "half-open");
    Ok(value
        .as_ref()
        .and_then(Value::as_str)
        .filter(known)
        .map(str::to_owned))
}

fn split_of<'de, D>(deserializer: D) -> std::result::Result<Option<SplitSeen>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let Some(Value::Object(record)) = Option::<Value>::deserialize(deserializer)? else {
        return Ok(None);
    };
    let Some(name) = name_of(record.get("name")) else {
        return Ok(None);
    };
    Ok(Some(SplitSeen {
        name: name.to_owned(),
        target: name_of(record.get("target")).map(str::to_owned),
    }))
}

fn given_of<'de, D>(deserializer: D) -> std::result::Result<Option<GivenSeen>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let Some(Value::Object(record)) = Option::<Value>::deserialize(deserializer)? else {
        return Ok(None);
    };
    let known = ["foreign", "ungiven"];
    let verdict = record.get("verdict").and_then(Value::as_str);
    Ok(Some(GivenSeen {
        verdict: verdict
            .filter(|text| known.contains(text))
            .map(str::to_owned),
        kind: name_of(record.get("kind")).map(str::to_owned),
    }))
}

fn shape_of<'de, D>(deserializer: D) -> std::result::Result<Option<ShapeSeen>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let Some(Value::Object(record)) = Option::<Value>::deserialize(deserializer)? else {
        return Ok(None);
    };
    // A shape is 16 hex digits, and everything else is one of a few
    // words: nothing that a client wrote is taken from here.
    let shape = |name: &str| {
        let text = record.get(name).and_then(Value::as_str)?;
        arkgate_engine::shapes::read(text).map(|_| text.to_owned())
    };
    let engines = ["chromium", "gecko", "webkit"];
    let known = ["listed", "http1", "rare", "rare-h2", "moved", "carried"];
    let says = record.get("says").and_then(Value::as_str);
    let signs = record.get("signs").and_then(Value::as_array);
    let signs = signs.map(|signs| signs.iter().filter_map(Value::as_str));
    let signs = signs.map(|signs| signs.filter(|sign| known.contains(sign)));
    Ok(Some(ShapeSeen {
        tls: shape("tls"),
        h2: shape("h2"),
        says: says
            .filter(|text| engines.contains(text))
            .map(str::to_owned),
        signs: signs
            .map(|signs| signs.take(known.len()).map(str::to_owned).collect())
            .unwrap_or_default(),
    }))
}

fn agent_of<'de, D>(deserializer: D) -> std::result::Result<Option<AgentSeen>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let Some(Value::Object(record)) = Option::<Value>::deserialize(deserializer)? else {
        return Ok(None);
    };
    let known = ["verified", "refused", "impostor", "invalid", "unknown"];
    let verdict = record.get("verdict").and_then(Value::as_str);
    Ok(Some(AgentSeen {
        verdict: verdict
            .filter(|text| known.contains(text))
            .map(str::to_owned),
        name: name_of(record.get("name")).map(str::to_owned),
    }))
}

fn scoring_of<'de, D>(deserializer: D) -> std::result::Result<Option<ScoringSeen>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let Some(Value::Object(record)) = Option::<Value>::deserialize(deserializer)? else {
        return Ok(None);
    };
    let word = |name: &str, known: &[&str]| {
        let text = record.get(name).and_then(Value::as_str);
        text.filter(|text| known.contains(text)).map(str::to_owned)
    };
    Ok(Some(ScoringSeen {
        mode: word("mode", &["shadow", "enforce"]),
        stage: record
            .get("stage")
            .and_then(Value::as_u64)
            .filter(|n| *n <= MAX_STAGE)
            .map(|n| n as u8),
        action: word(
            "action",
            &["detect", "slow", "challenge", "respond", "divert", "block"],
        ),
    }))
}

/// The parts of the flow record that the analytics count and filter.
#[derive(Debug, Default)]
struct FlowSeen {
    id: String,
    step: Option<String>,
    verdict: Option<String>,
    cause: Option<String>,
    journey: Option<String>,
}

/// The longest verdict and cause that a proxy writes are `reject` and
/// `out-of-sequence`.
const MAX_FLOW_VERDICT: usize = 16;
const MAX_FLOW_CAUSE: usize = 32;
/// The journey name of the audit record is 8 hex characters.
const MAX_FLOW_JOURNEY: usize = 16;

/// Reads the flow record of a line. Only an object with an id is one. A
/// proxy writes ids of the policy and words of a fixed list there, all of
/// them short and of `a-z`, `0-9` and `-`. A value of another type, of
/// other characters or over its bound is dropped and the request stays,
/// so that a damaged or hostile record neither loses a request nor puts
/// its own text into the tables of values.
fn flow_of<'de, D>(deserializer: D) -> std::result::Result<Option<FlowSeen>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let Some(Value::Object(record)) = Option::<Value>::deserialize(deserializer)? else {
        return Ok(None);
    };
    let word = |b: u8| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-');
    let text = |name: &str, most: usize| {
        let value = record.get(name).and_then(Value::as_str);
        value.filter(|text| !text.is_empty() && text.len() <= most && text.bytes().all(word))
    };
    let most = arkgate_engine::ir::Flow::MAX_ID_BYTES;
    let Some(id) = text("id", most) else {
        return Ok(None);
    };
    Ok(Some(FlowSeen {
        id: id.to_owned(),
        step: text("step", most).map(str::to_owned),
        verdict: text("verdict", MAX_FLOW_VERDICT).map(str::to_owned),
        cause: text("cause", MAX_FLOW_CAUSE).map(str::to_owned),
        journey: text("journey", MAX_FLOW_JOURNEY).map(str::to_owned),
    }))
}

impl Seen {
    /// The reason that the metrics of the proxy count this request under.
    fn reason(&self) -> &str {
        let first = self.reasons.first().or(self.shadow_reasons.first());
        first.map_or("NONE", String::as_str)
    }
    fn group(&self) -> Group {
        (
            self.route.clone().unwrap_or_default(),
            self.reason().into(),
            self.decision.clone(),
        )
    }
    fn weight(&self) -> f64 {
        self.weight
            .filter(|w| w.is_finite() && *w >= 0.0)
            .unwrap_or(1.0)
    }
    fn allowed(&self) -> bool {
        self.decision == "allow"
    }

    /// The values of a field. A request without one has the empty value.
    fn values(&self, field: &Field) -> Vec<Cow<'_, str>> {
        fn one(value: &Option<String>) -> Vec<Cow<'_, str>> {
            vec![Cow::Borrowed(value.as_deref().unwrap_or(""))]
        }
        fn text(value: Option<&str>) -> Vec<Cow<'_, str>> {
            vec![Cow::Borrowed(value.unwrap_or(""))]
        }
        let flow = |pick: fn(&FlowSeen) -> Option<&str>| text(self.flow.as_ref().and_then(pick));
        fn many<'a>(values: impl Iterator<Item = &'a String>) -> Vec<Cow<'a, str>> {
            let mut found: Vec<Cow<str>> = Vec::new();
            for value in values {
                if !found.contains(&Cow::Borrowed(value.as_str())) {
                    found.push(Cow::Borrowed(value));
                }
            }
            if found.is_empty() {
                found.push(Cow::Borrowed(""));
            }
            found
        }
        let number = |value: Option<u64>| {
            vec![value.map_or(Cow::Borrowed(""), |v| Cow::Owned(v.to_string()))]
        };
        match field {
            Field::Decision => vec![Cow::Borrowed(&self.decision)],
            Field::Reason => many(self.reasons.iter().chain(&self.shadow_reasons)),
            Field::Cause => vec![Cow::Owned(format!(
                "{}\n{}",
                self.route.as_deref().unwrap_or(""),
                self.reason()
            ))],
            Field::Rule => many(self.matched.iter()),
            Field::Route => one(&self.route),
            Field::Replica => one(&self.replica),
            Field::Method => one(&self.method),
            Field::Protocol => one(&self.protocol),
            Field::Host => one(&self.host),
            Field::Path => one(&self.path),
            Field::UserAgent => one(&self.user_agent),
            Field::Referer => one(&self.referer),
            Field::Origin => one(&self.origin),
            Field::Country => one(&self.country),
            Field::List => many(self.lists.iter()),
            Field::Client => one(&self.client),
            Field::Peer => one(&self.peer),
            Field::Policy => one(&self.policy),
            Field::Mode => one(&self.mode),
            Field::Trace => one(&self.trace),
            Field::Flow => flow(|seen| Some(seen.id.as_str())),
            Field::FlowStep => flow(|seen| seen.step.as_deref()),
            Field::FlowVerdict => flow(|seen| seen.verdict.as_deref()),
            Field::FlowCause => flow(|seen| seen.cause.as_deref()),
            Field::FlowJourney => flow(|seen| seen.journey.as_deref()),
            Field::Upstream => one(&self.upstream),
            Field::Split => text(self.split.as_ref().map(|seen| seen.name.as_str())),
            Field::SplitSide => text(self.split.as_ref().and_then(|seen| seen.target.as_deref())),
            Field::Breaker => one(&self.breaker),
            Field::Attempts => number(self.attempts.map(u64::from)),
            Field::ScoringMode => text(self.scoring.as_ref().and_then(|s| s.mode.as_deref())),
            Field::ScoringStage => {
                number(self.scoring.as_ref().and_then(|s| s.stage).map(u64::from))
            }
            Field::ScoringAction => text(self.scoring.as_ref().and_then(|s| s.action.as_deref())),
            Field::Agent => text(self.agent.as_ref().and_then(|a| a.name.as_deref())),
            Field::AgentVerdict => text(self.agent.as_ref().and_then(|a| a.verdict.as_deref())),
            Field::Given => text(self.given.as_ref().and_then(|g| g.verdict.as_deref())),
            Field::GivenKind => text(self.given.as_ref().and_then(|g| g.kind.as_deref())),
            Field::Shape => text(self.shape.as_ref().and_then(|s| s.tls.as_deref())),
            Field::ShapeH2 => text(self.shape.as_ref().and_then(|s| s.h2.as_deref())),
            Field::ShapeSays => text(self.shape.as_ref().and_then(|s| s.says.as_deref())),
            Field::ShapeSign => many(self.shape.iter().flat_map(|s| s.signs.iter())),
            Field::PromptSign => many(self.prompt.iter()),
            Field::Asn => number(self.asn.map(u64::from)),
            Field::Score => number(self.score.map(u64::from)),
            Field::Status => number((self.status > 0).then_some(self.status.into())),
            Field::Duration => number(Some(self.total_us / 1000)),
            Field::Header(name) => {
                let found = self.headers.as_ref().and_then(|all| all.get(name));
                vec![Cow::Borrowed(found.map_or("", String::as_str))]
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
enum Field {
    Decision,
    Reason,
    /// Route and first reason together, as the metrics count them.
    Cause,
    Rule,
    Route,
    Replica,
    Method,
    Protocol,
    Host,
    Path,
    UserAgent,
    Referer,
    Origin,
    Country,
    /// An address list with `report` that holds the client address. A request can have several.
    List,
    Client,
    Peer,
    Policy,
    Mode,
    /// The ID that the client got. Each request has its own.
    Trace,
    Flow,
    FlowStep,
    FlowVerdict,
    FlowCause,
    FlowJourney,
    /// The pool that served the request.
    Upstream,
    /// The split that chose the pool, and the side that got the request,
    Split,
    SplitSide,
    /// `open` or `half-open`.
    Breaker,
    /// Endpoints tried, when more than one.
    Attempts,
    /// What combined scoring knew about the client.
    ScoringMode,
    ScoringStage,
    ScoringAction,
    /// The agent of the policy that a request signed as or said it was,
    /// and what the proxy made of it.
    Agent,
    AgentVerdict,
    /// What an object that a request asked for was to its client, and the
    /// kind of the object.
    Given,
    GivenKind,
    /// The two shapes of the connection of a request, the browser engine
    /// that it names, and what its shape says of it.
    Shape,
    ShapeH2,
    ShapeSays,
    ShapeSign,
    /// What was found in the prompt of a request and in its answer.
    PromptSign,
    Asn,
    Score,
    Status,
    /// Whole milliseconds.
    Duration,
    Header(String),
}

const FIELDS: [(&str, Field); 46] = [
    ("decision", Field::Decision),
    ("reason", Field::Reason),
    ("cause", Field::Cause),
    ("rule", Field::Rule),
    ("route", Field::Route),
    ("replica", Field::Replica),
    ("method", Field::Method),
    ("protocol", Field::Protocol),
    ("host", Field::Host),
    ("path", Field::Path),
    ("user_agent", Field::UserAgent),
    ("referer", Field::Referer),
    ("origin", Field::Origin),
    ("country", Field::Country),
    ("list", Field::List),
    ("client", Field::Client),
    ("peer", Field::Peer),
    ("policy", Field::Policy),
    ("mode", Field::Mode),
    ("trace", Field::Trace),
    ("flow", Field::Flow),
    ("flow_step", Field::FlowStep),
    ("flow_verdict", Field::FlowVerdict),
    ("flow_cause", Field::FlowCause),
    ("flow_journey", Field::FlowJourney),
    ("upstream", Field::Upstream),
    ("split", Field::Split),
    ("split_side", Field::SplitSide),
    ("breaker", Field::Breaker),
    ("attempts", Field::Attempts),
    ("scoring_mode", Field::ScoringMode),
    ("scoring_stage", Field::ScoringStage),
    ("scoring_action", Field::ScoringAction),
    ("agent", Field::Agent),
    ("agent_verdict", Field::AgentVerdict),
    ("given", Field::Given),
    ("given_kind", Field::GivenKind),
    ("shape", Field::Shape),
    ("shape_h2", Field::ShapeH2),
    ("shape_says", Field::ShapeSays),
    ("shape_sign", Field::ShapeSign),
    ("prompt_sign", Field::PromptSign),
    ("asn", Field::Asn),
    ("score", Field::Score),
    ("status", Field::Status),
    ("duration", Field::Duration),
];
/// Not worth a list of the most frequent values.
const UNRANKED: [Field; 6] = [
    Field::FlowJourney,
    Field::Cause,
    Field::Score,
    Field::Duration,
    Field::Mode,
    Field::Trace,
];

impl Field {
    fn parse(name: &str) -> Option<Self> {
        if let Some(header) = name.strip_prefix("header:") {
            let valid = !header.is_empty() && header.len() <= 256;
            return valid.then(|| Self::Header(header.to_ascii_lowercase()));
        }
        let found = FIELDS.iter().find(|(known, _)| *known == name);
        found.map(|(_, field)| field.clone())
    }

    /// Read from the flow, split or scoring object of a stored request, or
    /// from a pool field. ClickHouse has no column for these, so a question
    /// about them is answered by the files.
    fn flow_only(&self) -> bool {
        matches!(
            self,
            Self::Flow
                | Self::FlowStep
                | Self::FlowVerdict
                | Self::FlowCause
                | Self::FlowJourney
                | Self::Upstream
                | Self::Split
                | Self::SplitSide
                | Self::Breaker
                | Self::Attempts
                | Self::ScoringMode
                | Self::ScoringStage
                | Self::ScoringAction
                | Self::Agent
                | Self::AgentVerdict
                | Self::Given
                | Self::GivenKind
                | Self::Shape
                | Self::ShapeH2
                | Self::ShapeSays
                | Self::ShapeSign
                | Self::PromptSign
                | Self::List
        )
    }
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
enum Op {
    Is,
    IsNot,
    Contains,
    NotContains,
    StartsWith,
    NotStartsWith,
    AtLeast,
    AtMost,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Filter {
    field: String,
    op: Op,
    /// One of them is enough. The negative operators refuse each of them.
    values: Vec<String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Query {
    /// The last seconds until now. In its place `from` and `to`, in seconds
    /// since 1970.
    last: Option<u64>,
    from: Option<u64>,
    to: Option<u64>,
    group: Option<String>,
    filters: Vec<Filter>,
    /// How many single requests the answer holds.
    rows: usize,
}

#[derive(Debug, Serialize)]
pub struct Series {
    /// None is the sum of everything that has no series of its own.
    pub name: Option<String>,
    pub total: u64,
    pub values: Vec<u64>,
}

#[derive(Debug, Serialize)]
pub struct Answer {
    pub step: u64,
    pub first: u64,
    pub last: u64,
    pub from: u64,
    pub to: u64,
    /// Requests that match, estimated from the stored ones.
    pub total: u64,
    /// How many stored requests that estimate comes from.
    pub stored: u64,
    /// Time of the oldest stored request, whether it matches or not.
    pub oldest: Option<u64>,
    pub decisions: Vec<Series>,
    pub groups: Vec<Series>,
    /// Per field the most frequent values.
    pub top: BTreeMap<String, Vec<(String, u64)>>,
    /// Time in milliseconds that 99% of the inspections took at most.
    pub inspection_ms: Option<f64>,
    pub rows: Vec<Value>,
    /// Where the answer comes from: `files` or `clickhouse`.
    pub storage: &'static str,
    /// ClickHouse is set up and did not answer, so the files did.
    pub degraded: bool,
}

impl Query {
    /// A question for the traffic map: a period and filters, nothing else.
    pub fn for_map(
        last: Option<u64>,
        from: Option<u64>,
        to: Option<u64>,
        filters: Vec<Filter>,
    ) -> Self {
        Self {
            last,
            from,
            to,
            group: None,
            filters,
            rows: 0,
        }
    }
}

/// One stored request as the traffic map reads it. It holds no address,
/// no path and no header.
pub struct Hit<'a> {
    pub time: u64,
    pub weight: f64,
    pub decision: &'a str,
    /// Allowed, and a rule in shadow mode would have acted.
    pub shadow: bool,
    /// The answer to the client was a 5xx.
    pub error: bool,
    pub country: Option<&'a str>,
    pub asn: Option<u32>,
    /// The address lists with `report` that hold the client address.
    pub lists: &'a [String],
    pub mode: Option<&'a str>,
    pub ingress: Option<&'a str>,
    pub host: Option<&'a str>,
    pub route: Option<&'a str>,
    pub upstream: Option<&'a str>,
    pub reason: &'a str,
}

/// A question that was checked, ready for the files or for ClickHouse.
pub struct Plan {
    from: u64,
    to: u64,
    tests: Vec<Test>,
    group: Field,
    rows: usize,
}

impl Plan {
    pub fn from(&self) -> u64 {
        self.from
    }
    pub fn to(&self) -> u64 {
        self.to
    }
    /// Whether the question names a field that only the files hold.
    pub fn needs_files(&self) -> bool {
        self.group.flow_only() || self.tests.iter().any(|test| test.field.flow_only())
    }
}

/// A value to compare with, ready for many requests.
enum Wanted {
    Text(String),
    Network(IpAddr, u8),
    Number(f64),
}

struct Test {
    field: Field,
    op: Op,
    values: Vec<Wanted>,
}

fn network(text: &str) -> Option<(IpAddr, u8)> {
    let (address, length) = text.split_once('/')?;
    let address: IpAddr = address.parse().ok()?;
    let length: u8 = length.parse().ok()?;
    (length <= if address.is_ipv4() { 32 } else { 128 }).then_some((address, length))
}

fn inside(address: IpAddr, (net, length): (IpAddr, u8)) -> bool {
    let cut = |bits: u128, width: u8| {
        let shift = u32::from(width - length);
        bits.checked_shr(shift).unwrap_or(0)
    };
    match (address, net) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            cut(u32::from(a).into(), 32) == cut(u32::from(b).into(), 32)
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => cut(a.into(), 128) == cut(b.into(), 128),
        _ => false,
    }
}

impl Test {
    fn new(filter: &Filter) -> std::result::Result<Self, String> {
        let name = &filter.field;
        let field = Field::parse(name).ok_or(format!("There is no field {name}."))?;
        if filter.values.is_empty() || filter.values.len() > 50 {
            return Err("A filter needs 1 to 50 values.".into());
        }
        if filter.values.iter().any(|v| v.len() > 512) {
            return Err("A filter value has at most 512 characters.".into());
        }
        // An ID is looked for as a whole. A value of another form is a
        // mistake of the person who asks, and it is not repeated to them.
        let id =
            |v: &String| v.len() == 16 && v.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        if field == Field::Trace && !(filter.op == Op::Is && filter.values.iter().all(id)) {
            return Err(
                "A trace ID is 16 hex digits in lower case, and its only operator is \"is\"."
                    .into(),
            );
        }
        let exact = matches!(filter.op, Op::Is | Op::IsNot);
        let number = matches!(filter.op, Op::AtLeast | Op::AtMost);
        let read = |text: &String| {
            if number {
                let value = text.trim().parse::<f64>().ok().filter(|v| v.is_finite());
                return value
                    .map(Wanted::Number)
                    .ok_or(format!("{text} is not a number."));
            }
            if exact && matches!(field, Field::Client | Field::Peer) && text.contains('/') {
                return network(text)
                    .map(|(address, length)| Wanted::Network(address, length))
                    .ok_or(format!("{text} is not a network such as 192.0.2.0/24."));
            }
            let text = match field {
                Field::Asn if exact => text.trim_start_matches(['A', 'S', 'a', 's']).into(),
                _ if exact => text.clone(),
                _ => text.to_lowercase(),
            };
            Ok(Wanted::Text(text))
        };
        let values = filter
            .values
            .iter()
            .map(read)
            .collect::<std::result::Result<_, _>>()?;
        Ok(Self {
            field,
            op: filter.op,
            values,
        })
    }

    fn fits(&self, seen: &Seen) -> bool {
        let found = seen.values(&self.field);
        let meets = |wanted: &Wanted| {
            found.iter().any(|value| match (wanted, self.op) {
                (Wanted::Network(net, length), _) => {
                    value.parse().is_ok_and(|a| inside(a, (*net, *length)))
                }
                (Wanted::Number(limit), op) => value.parse::<f64>().is_ok_and(|v| match op {
                    Op::AtLeast => v >= *limit,
                    _ => v <= *limit,
                }),
                (Wanted::Text(text), Op::Is | Op::IsNot) => value == text,
                (Wanted::Text(text), Op::StartsWith | Op::NotStartsWith) => {
                    value.to_lowercase().starts_with(text)
                }
                (Wanted::Text(text), _) => value.to_lowercase().contains(text),
            })
        };
        let refuses = matches!(self.op, Op::IsNot | Op::NotContains | Op::NotStartsWith);
        self.values.iter().any(meets) != refuses
    }
}

/// Sums per value, with a limit on the number of values.
#[derive(Default)]
struct Sums {
    found: HashMap<String, f64>,
}

impl Sums {
    fn add(&mut self, value: &str, weight: f64) {
        if let Some(sum) = self.found.get_mut(value) {
            *sum += weight;
        } else if self.found.len() < MAX_VALUES {
            self.found.insert(value.into(), weight);
        }
    }
    fn top(self) -> Vec<(String, u64)> {
        let mut all: Vec<_> = self.found.into_iter().collect();
        all.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        all.truncate(TOP);
        let whole = |(name, sum): (String, f64)| (name, sum.round() as u64);
        all.into_iter().map(whole).collect()
    }
}

/// Courses over time per value.
struct Courses {
    length: usize,
    found: HashMap<String, BTreeMap<usize, f64>>,
    rest: Vec<f64>,
}

impl Courses {
    fn new(length: usize) -> Self {
        Self {
            length,
            found: HashMap::new(),
            rest: vec![0.0; length],
        }
    }
    fn add(&mut self, value: &str, at: usize, weight: f64) {
        if !self.found.contains_key(value) {
            if self.found.len() >= MAX_VALUES {
                self.rest[at] += weight;
                return;
            }
            self.found.insert(value.into(), BTreeMap::new());
        }
        if let Some(course) = self.found.get_mut(value) {
            *course.entry(at).or_default() += weight;
        }
    }
    fn series(mut self) -> Vec<Series> {
        let mut all: Vec<(String, f64, BTreeMap<usize, f64>)> = self
            .found
            .into_iter()
            .map(|(name, course)| (name, course.values().sum(), course))
            .collect();
        all.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        for (_, _, course) in all.iter().skip(TOP) {
            for (at, weight) in course {
                self.rest[*at] += weight;
            }
        }
        all.truncate(TOP);
        let mut series: Vec<Series> = all
            .into_iter()
            .map(|(name, total, course)| {
                let mut values = vec![0; self.length];
                for (at, weight) in course {
                    values[at] = weight.round() as u64;
                }
                Series {
                    name: Some(name),
                    total: total.round() as u64,
                    values,
                }
            })
            .collect();
        let rest: f64 = self.rest.iter().sum();
        if rest > 0.0 {
            series.push(Series {
                name: None,
                total: rest.round() as u64,
                values: self.rest.iter().map(|v| v.round() as u64).collect(),
            });
        }
        series
    }
}

/// The shortest step that covers a period with at most `MAX_STEPS` of them.
fn step(seconds: u64) -> u64 {
    const STEPS: [u64; 12] = [
        5, 10, 30, 60, 300, 900, 1800, 3600, 7200, 10_800, 21_600, 43_200,
    ];
    let fits = |step: &&u64| seconds.div_ceil(**step) <= MAX_STEPS;
    STEPS
        .iter()
        .find(fits)
        .copied()
        .unwrap_or(86_400 * seconds.div_ceil(86_400 * MAX_STEPS))
}

#[derive(Default)]
struct Files {
    /// Lines per hour and kind, for the hours that were written to.
    lines: HashMap<(u64, bool), usize>,
    /// The second of the newest stored event of each replica, and the
    /// request numbers of that second.
    newest: HashMap<String, (u64, HashSet<u64>)>,
    /// The hour of the last cleaning.
    cleaned: u64,
    failing: bool,
}

pub struct History {
    directory: PathBuf,
    days: std::sync::atomic::AtomicU64,
    files: Mutex<Files>,
    /// One search at a time, each may read every file.
    search: Mutex<()>,
    /// Set when more than one admin process uses the state. Only the leader
    /// writes then.
    cluster: std::sync::OnceLock<std::sync::Arc<crate::cluster::Cluster>>,
    /// The newest requests, kept in memory for the live map.
    pub live: crate::live::Live,
}

fn parse(line: &str) -> Option<Seen> {
    serde_json::from_str(line).ok()
}

/// The whole lines of a file. A line that is not text is left out, and so is
/// a last line that the writer has not finished.
fn lines(path: &Path) -> Result<Vec<String>> {
    let file = match File::open(path) {
        Ok(file) => BufReader::with_capacity(1 << 16, file),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error.into()),
    };
    let mut all = Vec::new();
    for line in file.split(b'\n') {
        all.extend(String::from_utf8(line?).ok());
    }
    Ok(all)
}

/// Whether new lines can follow directly. A write that stopped in the middle
/// leaves a line without its end.
fn complete(path: &Path) -> Result<bool> {
    let mut file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(true),
        Err(error) => return Err(error.into()),
    };
    if file.metadata()?.len() == 0 {
        return Ok(true);
    }
    file.seek(SeekFrom::End(-1))?;
    let mut last = [0];
    file.read_exact(&mut last)?;
    Ok(last[0] == b'\n')
}

/// Keeps about `wanted` of the lines of one kind and gives them the weight of
/// the ones that go. Each group of requests keeps its sum and at least one
/// line, spread over its time.
fn thin(all: Vec<String>, wanted: usize) -> Vec<String> {
    let total = all.len().max(1);
    let mut groups: BTreeMap<Group, Vec<(u64, f64, String)>> = BTreeMap::new();
    for line in all {
        if let Some(seen) = parse(&line) {
            let entry = (seen.timestamp, seen.weight(), line);
            groups.entry(seen.group()).or_default().push(entry);
        }
    }
    let mut kept = Vec::new();
    for mut group in groups.into_values() {
        group.sort_by_key(|entry| entry.0);
        let sum: f64 = group.iter().map(|entry| entry.1).sum();
        // Lines that stand for no request have no share to keep.
        if sum <= 0.0 {
            continue;
        }
        let room = (group.len() * wanted).div_ceil(total).max(1);
        let each = sum / room as f64;
        // A line with twice the weight has twice the chance to stay.
        let mut passed = 0.0;
        let mut taken = 0;
        for (time, weight, line) in group {
            passed += weight;
            let reached = ((passed / each + 0.5 + 1e-9).floor() as usize).min(room);
            if reached > taken {
                let weight = (reached - taken) as f64 * each;
                taken = reached;
                if let Ok(mut value) = serde_json::from_str::<Value>(&line) {
                    value["weight"] = Value::from(weight);
                    kept.push((time, value.to_string()));
                }
            }
        }
    }
    kept.sort_by_key(|entry| entry.0);
    kept.into_iter().map(|entry| entry.1).collect()
}

/// Remembers an event as the newest of its replica, if it is.
fn note(newest: &mut HashMap<String, (u64, HashSet<u64>)>, event: &Value) {
    let (Some(replica), Some(time)) = (event["replica"].as_str(), event["timestamp"].as_u64())
    else {
        return;
    };
    let number = event["request_id"].as_u64().unwrap_or(0);
    let entry = newest.entry(replica.into()).or_default();
    if time > entry.0 {
        *entry = (time, HashSet::new());
    }
    if time == entry.0 {
        entry.1.insert(number);
    }
}

impl History {
    fn days(&self) -> u64 {
        self.days.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Requests older than this many days are removed with the next
    /// request that is stored, and are not shown from now on.
    pub fn keep_days(&self, days: u64) {
        self.days.store(days, std::sync::atomic::Ordering::Relaxed);
    }

    pub fn open(state: &Path, days: u64) -> Result<Self> {
        let directory = state.join("history");
        fs::create_dir_all(&directory)?;
        // Paths and addresses of clients are in here.
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))?;
        let history = Self {
            directory,
            days: days.into(),
            files: Mutex::default(),
            search: Mutex::default(),
            cluster: std::sync::OnceLock::new(),
            live: crate::live::Live::new(now_seconds()),
        };
        // What was stored before this start must not be stored again. Events
        // of the same second are next to the end of an hour at most.
        let mut newest = HashMap::new();
        for hour in history.hours()?.iter().take(2) {
            for line in lines(&history.path(*hour))? {
                if let Ok(event) = serde_json::from_str::<Value>(&line) {
                    note(&mut newest, &event);
                }
            }
        }
        history.files.lock().map_err(|_| "a history failed")?.newest = newest;
        Ok(history)
    }

    fn path(&self, hour: u64) -> PathBuf {
        self.directory.join(format!("{hour}.jsonl"))
    }

    /// The hours that have a file, newest first.
    fn hours(&self) -> Result<Vec<u64>> {
        let mut hours = Vec::new();
        for entry in fs::read_dir(&self.directory)? {
            let name = entry?.file_name();
            let hour = name.to_str().and_then(|n| n.strip_suffix(".jsonl"));
            hours.extend(hour.and_then(|h| h.parse::<u64>().ok()));
        }
        hours.sort_by_key(|hour| Reverse(*hour));
        Ok(hours)
    }

    /// Whether an event of a replica is stored, as far as that can be known
    /// from the time of its newest stored event.
    pub fn has(&self, replica: &str, time: u64, number: u64) -> bool {
        let Ok(files) = self.files.lock() else {
            return false;
        };
        let known = files.newest.get(replica);
        known.is_some_and(|(newest, numbers)| {
            time < *newest || (time == *newest && numbers.contains(&number))
        })
    }

    /// Makes this the history of a cluster of admin processes: only the
    /// leader stores requests.
    pub fn share(&self, cluster: std::sync::Arc<crate::cluster::Cluster>) {
        let _ = self.cluster.set(cluster);
    }

    /// Learns again from the files what is stored. A process that becomes
    /// the leader knows only what it wrote itself, and the files hold what
    /// the leaders before it wrote.
    pub(crate) fn resync(&self) -> Result<()> {
        let mut newest = HashMap::new();
        for hour in self.hours()?.iter().take(2) {
            for line in lines(&self.path(*hour))? {
                if let Ok(event) = serde_json::from_str::<Value>(&line) {
                    note(&mut newest, &event);
                }
            }
        }
        let mut files = self.files.lock().map_err(|_| "a history failed")?;
        files.newest = newest;
        files.lines.clear();
        files.cleaned = 0;
        Ok(())
    }

    /// Stores events that have their weight and replica. A disk that is full
    /// must not stop the admin server, so a failure only goes to the log.
    pub fn add(&self, events: &[Value], now: u64) {
        self.live.note(events);
        // A leader that was paused must not write after another one took
        // over: the fence is held while the files are written.
        let _fence = match self.cluster.get() {
            Some(cluster) => match cluster.fence() {
                Some(fence) => Some(fence),
                None => return,
            },
            None => None,
        };
        let Ok(mut files) = self.files.lock() else {
            return;
        };
        match self.store(&mut files, events, now) {
            Ok(()) => files.failing = false,
            Err(error) => {
                if !files.failing {
                    eprintln!("admin: cannot store requests for the analytics: {error}");
                }
                files.failing = true;
            }
        }
    }

    fn store(&self, files: &mut Files, events: &[Value], now: u64) -> Result<()> {
        let mut hours: BTreeMap<u64, Vec<(bool, String)>> = BTreeMap::new();
        for event in events {
            let time = event["timestamp"].as_u64().unwrap_or(0);
            // A clock that is wrong would keep its file forever.
            if time > now + HOUR || time + self.days() * 24 * HOUR < now {
                continue;
            }
            note(&mut files.newest, event);
            let line = (event["decision"] == "allow", event.to_string());
            hours.entry(time - time % HOUR).or_default().push(line);
        }
        for (hour, new) in hours {
            let path = self.path(hour);
            if !files.lines.contains_key(&(hour, true)) {
                let mut counts = [0, 0];
                for seen in lines(&path)?.iter().filter_map(|l| parse(l)) {
                    counts[usize::from(seen.allowed())] += 1;
                }
                files.lines.insert((hour, false), counts[0]);
                files.lines.insert((hour, true), counts[1]);
            }
            // A line that a failed write cut off must not swallow the next one.
            let mut text = String::new();
            if !complete(&path)? {
                text.push('\n');
            }
            for (allowed, line) in &new {
                text.push_str(line);
                text.push('\n');
                *files.lines.entry((hour, *allowed)).or_default() += 1;
            }
            let mut options = OpenOptions::new();
            let mut file = options.append(true).create(true).mode(0o600).open(&path)?;
            file.write_all(text.as_bytes())?;
            let full = |allowed| files.lines.get(&(hour, allowed)).is_some_and(|n| *n > FULL);
            if full(true) || full(false) {
                let counts = self.shrink(hour, FULL, FULL / 2)?;
                files.lines.insert((hour, false), counts[0]);
                files.lines.insert((hour, true), counts[1]);
            }
        }
        let hour = now - now % HOUR;
        if files.cleaned != hour {
            self.clean(now)?;
            files.lines.retain(|(h, _), _| h + RECENT > now);
            files.cleaned = hour;
        }
        Ok(())
    }

    /// Thins out each kind that has more than `limit` lines down to `wanted`.
    fn shrink(&self, hour: u64, limit: usize, wanted: usize) -> Result<[usize; 2]> {
        let path = self.path(hour);
        let mut kinds = [Vec::new(), Vec::new()];
        for line in lines(&path)? {
            if let Some(seen) = parse(&line) {
                kinds[usize::from(seen.allowed())].push(line);
            }
        }
        if kinds.iter().all(|kind| kind.len() <= limit) {
            return Ok(kinds.map(|kind| kind.len()));
        }
        let kinds = kinds.map(|kind| {
            if kind.len() > limit {
                thin(kind, wanted)
            } else {
                kind
            }
        });
        let part = self.directory.join("part");
        let mut options = OpenOptions::new();
        let file = options
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&part)?;
        let mut out = BufWriter::new(file);
        for line in kinds.iter().flatten() {
            writeln!(out, "{line}")?;
        }
        out.flush()?;
        fs::rename(part, path)?;
        Ok(kinds.map(|kind| kind.len()))
    }

    fn clean(&self, now: u64) -> Result<()> {
        let mut bytes = 0;
        for hour in self.hours()? {
            let path = self.path(hour);
            let expired = hour + HOUR + self.days() * 24 * HOUR < now;
            if expired || bytes + fs::metadata(&path)?.len() > MAX_BYTES {
                fs::remove_file(path)?;
                continue;
            }
            // `OLD` is what one pass leaves at most per group of requests, so
            // twice as much means that the file was not thinned out yet.
            if hour + RECENT < now {
                self.shrink(hour, OLD * 2, OLD)?;
            }
            bytes += fs::metadata(path)?.len();
        }
        Ok(())
    }

    /// The outer error is a mistake in the question.
    pub fn search(&self, query: &Query, now: u64) -> std::result::Result<Result<Answer>, String> {
        Ok(self.read(&self.plan(query, now)?))
    }

    pub fn plan(&self, query: &Query, now: u64) -> std::result::Result<Plan, String> {
        // `to` is not part of the period, so this second needs the next one.
        let to = query.to.unwrap_or(u64::MAX).min(now + 1);
        let from = match (query.last, query.from) {
            (Some(seconds), None) if query.to.is_none() => to.saturating_sub(seconds),
            (None, Some(from)) => from,
            _ => return Err("Give either the last seconds or a start.".into()),
        };
        // Older requests are not there, and the chart would be empty for them.
        let from = from.max(now.saturating_sub(self.days() * 24 * HOUR));
        if from >= to {
            return Err(
                "The period has to start before it ends, and not before the oldest stored request."
                    .into(),
            );
        }
        if query.filters.len() > 20 {
            return Err("At most 20 filters work at the same time.".into());
        }
        let tests = query
            .filters
            .iter()
            .map(Test::new)
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let group = query.group.as_deref().unwrap_or("decision");
        let group = Field::parse(group).ok_or(format!("There is no field {group}."))?;
        if group == Field::Trace {
            return Err("Requests cannot be grouped by their trace ID.".into());
        }
        Ok(Plan {
            from,
            to,
            tests,
            group,
            rows: query.rows.min(MAX_ROWS),
        })
    }

    /// The newest `most` stored requests of the period that name a route and
    /// a client, as (second, number of the request, client, route), newest
    /// first. For the suggestion of a flow from traffic: it reads the files
    /// and keeps at most `most` short entries.
    pub fn sample(
        &self,
        from: u64,
        to: u64,
        most: usize,
    ) -> Result<Vec<(u64, u64, String, String)>> {
        let _one = self.search.lock().map_err(|_| "a search failed")?;
        let mut out: Vec<(u64, u64, String, String)> = Vec::new();
        for hour in self.hours()? {
            if hour >= to || hour + HOUR <= from {
                continue;
            }
            if out.len() >= most {
                break;
            }
            let mut found = Vec::new();
            for line in lines(&self.path(hour))? {
                let Some(seen) = parse(&line) else { continue };
                if seen.timestamp < from || seen.timestamp >= to {
                    continue;
                }
                let (Some(client), Some(route)) = (seen.client, seen.route) else {
                    continue;
                };
                if client.is_empty() || client.len() > 64 || route.is_empty() || route.len() > 64 {
                    continue;
                }
                found.push((seen.timestamp, seen.request_id, client, route));
            }
            found.sort_by_key(|one| Reverse((one.0, one.1)));
            found.truncate(most - out.len());
            out.append(&mut found);
        }
        Ok(out)
    }

    /// The newest `most` stored requests of the period that name a client,
    /// with their route when one matched and whether the gateway let them
    /// through. For the usual order of the routes: it reads the
    /// files and keeps at most `most` short entries.
    pub(crate) fn walked(
        &self,
        from: u64,
        to: u64,
        most: usize,
    ) -> Result<Vec<crate::order::Walked>> {
        let _one = self.search.lock().map_err(|_| "a search failed")?;
        let mut out: Vec<crate::order::Walked> = Vec::new();
        // The newest hour first, and inside the hour the order of the
        // requests: a file has the requests of one second in the order
        // that they were collected in, which is not the one they came in.
        for hour in self.hours()? {
            if hour >= to || hour + HOUR <= from {
                continue;
            }
            if out.len() >= most {
                break;
            }
            let mut found = Vec::new();
            for line in lines(&self.path(hour))? {
                let Some(seen) = parse(&line) else { continue };
                if seen.timestamp < from || seen.timestamp >= to {
                    continue;
                }
                let allowed = seen.allowed();
                let (Some(client), route) = (seen.client, seen.route.unwrap_or_default()) else {
                    continue;
                };
                if client.is_empty() || client.len() > 64 || route.len() > 64 {
                    continue;
                }
                let time = seen.timestamp;
                found.push(crate::order::Walked {
                    time,
                    number: seen.request_id,
                    client,
                    route,
                    allowed,
                });
            }
            found.sort_by_key(|one| (one.time, one.number));
            let skip = found.len().saturating_sub(most - out.len());
            out.extend(found.into_iter().skip(skip));
        }
        Ok(out)
    }

    /// Calls `each` for every stored request of the period that passes the
    /// filters. Gives back the estimated number of requests and the number
    /// of stored ones that it comes from.
    pub fn walk(&self, plan: &Plan, mut each: impl FnMut(&Hit<'_>)) -> Result<(u64, u64)> {
        let _one = self.search.lock().map_err(|_| "a search failed")?;
        let (mut total, mut stored) = (0.0, 0u64);
        for hour in self.hours()? {
            if hour >= plan.to || hour + HOUR <= plan.from {
                continue;
            }
            for line in lines(&self.path(hour))? {
                let Some(seen) = parse(&line) else { continue };
                if seen.timestamp < plan.from || seen.timestamp >= plan.to {
                    continue;
                }
                if !plan.tests.iter().all(|test| test.fits(&seen)) {
                    continue;
                }
                let weight = seen.weight();
                total += weight;
                stored += 1;
                each(&Hit {
                    time: seen.timestamp,
                    weight,
                    decision: &seen.decision,
                    shadow: seen.allowed() && !seen.shadow_reasons.is_empty(),
                    error: seen.status >= 500,
                    country: seen.country.as_deref(),
                    asn: seen.asn,
                    lists: &seen.lists,
                    mode: seen.mode.as_deref(),
                    ingress: seen.ingress.as_deref(),
                    host: seen.host.as_deref(),
                    route: seen.route.as_deref(),
                    upstream: seen.upstream.as_deref(),
                    reason: seen.reason(),
                });
            }
        }
        Ok((total.round() as u64, stored))
    }

    pub fn read(&self, plan: &Plan) -> Result<Answer> {
        let (from, to, rows) = (plan.from, plan.to, plan.rows);
        let (tests, group) = (&plan.tests, &plan.group);
        let _one = self.search.lock().map_err(|_| "a search failed")?;
        let step = step(to - from);
        let first = from - from % step;
        let last = (to - 1) - (to - 1) % step;
        let length = ((last - first) / step + 1) as usize;
        let mut decisions = Courses::new(length);
        let mut groups = Courses::new(length);
        let ranked: Vec<&(&str, Field)> = FIELDS
            .iter()
            .filter(|(_, f)| !UNRANKED.contains(f))
            .collect();
        let mut top: Vec<Sums> = ranked.iter().map(|_| Sums::default()).collect();
        let mut headers: BTreeMap<String, Sums> = BTreeMap::new();
        let (mut total, mut stored) = (0.0, 0);
        let mut times: Vec<(u64, f64)> = Vec::new();
        let mut latest: Vec<(u64, u64, String)> = Vec::new();
        let hours = self.hours()?;
        let mut oldest = hours.last().copied();
        for hour in &hours {
            // A cut in the order of the hours: the rest is older.
            if *hour >= to || hour + HOUR <= from {
                continue;
            }
            let mut found = Vec::new();
            for line in lines(&self.path(*hour))? {
                let Some(seen) = parse(&line) else { continue };
                if seen.timestamp < from || seen.timestamp >= to {
                    continue;
                }
                if !tests.iter().all(|test| test.fits(&seen)) {
                    continue;
                }
                let weight = seen.weight();
                let at = ((seen.timestamp - first) / step) as usize;
                total += weight;
                stored += 1;
                decisions.add(&seen.decision, at, weight);
                for value in seen.values(group) {
                    groups.add(&value, at, weight);
                }
                for ((_, field), sums) in ranked.iter().zip(&mut top) {
                    for value in seen.values(field).iter().filter(|v| !v.is_empty()) {
                        sums.add(value, weight);
                    }
                }
                for (name, value) in seen.headers.iter().flatten() {
                    if headers.contains_key(name) || headers.len() < 32 {
                        headers.entry(name.clone()).or_default().add(value, weight);
                    }
                }
                if seen.engine_us > 0 {
                    times.push((seen.engine_us, weight));
                }
                if latest.len() < rows {
                    found.push((seen.timestamp, stored, line));
                }
            }
            // The files are in order, the lines of one file nearly are.
            found.sort_by_key(|entry| Reverse((entry.0, entry.1)));
            found.truncate(rows - latest.len());
            latest.append(&mut found);
        }
        if let Some(hour) = oldest {
            let all = lines(&self.path(hour))?;
            let times = all.iter().filter_map(|l| parse(l));
            oldest = times.map(|s| s.timestamp).min().or(oldest);
        }
        let names = ranked.iter().map(|(name, _)| (*name).to_owned());
        let mut top: BTreeMap<_, _> = names.zip(top.into_iter().map(Sums::top)).collect();
        top.extend(
            headers
                .into_iter()
                .map(|(name, sums)| (format!("header:{name}"), sums.top())),
        );
        times.sort_by_key(|time| time.0);
        let wanted = times.iter().map(|t| t.1).sum::<f64>() * 0.99;
        let mut passed = 0.0;
        let slow = times.iter().find(|(_, weight)| {
            passed += weight;
            passed >= wanted
        });
        Ok(Answer {
            step,
            first,
            last,
            from,
            to,
            total: total.round() as u64,
            stored,
            oldest,
            decisions: decisions.series(),
            groups: groups.series(),
            top,
            inspection_ms: slow.map(|(us, _)| *us as f64 / 1000.0),
            rows: latest
                .iter()
                .filter_map(|(_, _, l)| serde_json::from_str(l).ok())
                .collect(),
            storage: "files",
            degraded: false,
        })
    }
}

fn now_seconds() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Route, reason and decision of an event, as the metrics of a proxy count it.
pub fn group(event: &Value) -> Group {
    let text = |value: &Value| value.as_str().unwrap_or("").to_owned();
    let reason = ["reasons", "shadow_reasons"]
        .into_iter()
        .find_map(|k| event[k][0].as_str());
    (
        text(&event["route"]),
        reason.unwrap_or("NONE").into(),
        text(&event["decision"]),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const NOW: u64 = 1_800_000_000;

    fn event(time: u64, path: &str, decision: &str) -> Value {
        let reasons = if decision == "allow" {
            json!([])
        } else {
            json!(["R"])
        };
        json!({"timestamp": time, "request_id": time, "weight": 1.0, "replica": "a",
            "method": "GET", "host": "example.com", "path": path, "status": 200,
            "client": "192.0.2.7", "asn": 64500, "route": "r", "decision": decision,
            "reasons": reasons, "shadow_reasons": [], "matched": ["crs-942100"],
            "user_agent": null, "headers": {"x-app": "One"},
            "engine_us": 100, "total_us": 2500, "score": null})
    }

    fn history() -> (tempfile::TempDir, History) {
        let dir = tempfile::tempdir().unwrap();
        let history = History::open(dir.path(), 31).unwrap();
        (dir, history)
    }

    fn ask(history: &History, query: Value) -> Answer {
        let query = serde_json::from_value(query).unwrap();
        history.search(&query, NOW).unwrap().unwrap()
    }

    #[test]
    fn the_walk_of_a_client_is_its_newest_requests_in_the_order_that_they_came_in() {
        let (_dir, history) = history();
        let mut events = Vec::new();
        // The collector hands over the requests of one second in another
        // order than they came in: their numbers say which one it was.
        for (at, route) in [(2, "cart"), (0, "home"), (1, "catalog")] {
            let mut one = event(NOW - 30, "/", "allow");
            one["request_id"] = json!(at);
            one["route"] = json!(route);
            events.push(one);
        }
        // A request that matched no route is kept with an empty route, so
        // a refusal on it is seen. One without a client is left out.
        let mut lost = event(NOW - 20, "/none", "block");
        lost["route"] = Value::Null;
        let mut nobody = event(NOW - 10, "/", "allow");
        nobody["client"] = Value::Null;
        let old = event(NOW - 4000, "/", "allow");
        events.extend([lost, nobody, old]);
        history.add(&events, NOW);
        let read = |from, most| {
            let found = history.walked(from, NOW + 1, most).unwrap();
            let one = |w: &crate::order::Walked| (w.time, w.route.clone(), w.allowed);
            found.iter().map(one).collect::<Vec<_>>()
        };
        let all = read(NOW - 60, 100);
        let names: Vec<&str> = all.iter().map(|one| one.1.as_str()).collect();
        // Three requests of one second are in the order of their numbers.
        assert_eq!(names, ["home", "catalog", "cart", ""]);
        let flow = history.sample(NOW - 60, NOW + 1, 100).unwrap();
        let flow: Vec<&str> = flow.iter().map(|one| one.3.as_str()).collect();
        assert_eq!(flow, ["cart", "catalog", "home"]);
        assert_eq!(all[3], (NOW - 20, String::new(), false));
        assert!(all[..3].iter().all(|one| one.2));
        // The newest ones when there are more than asked for, and the
        // period is the period.
        let names = |from, most| read(from, most).into_iter().map(|one| one.1);
        assert_eq!(names(NOW - 60, 2).collect::<Vec<_>>(), ["cart", ""]);
        assert_eq!(names(NOW - 5000, 100).count(), 5);
        assert_eq!(names(NOW - 25, 100).count(), 1);
    }

    #[test]
    fn filters_narrow_down_and_exclude() {
        let (_dir, history) = history();
        history.add(
            &[
                event(NOW - 10, "/a", "allow"),
                event(NOW - 20, "/a/b", "block"),
                event(NOW - 4000, "/c", "allow"),
            ],
            NOW,
        );
        let count = |field: &str, op: &str, values: Value| {
            let filters = json!([{"field": field, "op": op, "values": values}]);
            ask(&history, json!({"last": 86400, "filters": filters})).total
        };
        for (field, op, values, wanted) in [
            ("path", "is", json!(["/a"]), 1),
            ("path", "is", json!(["/a", "/c"]), 2),
            ("path", "is_not", json!(["/a"]), 2),
            ("path", "is_not", json!(["/a", "/c"]), 1),
            ("path", "starts_with", json!(["/A"]), 2),
            ("path", "not_starts_with", json!(["/a"]), 1),
            ("path", "contains", json!(["B"]), 1),
            ("path", "not_contains", json!(["b"]), 2),
            ("client", "is", json!(["192.0.2.0/24"]), 3),
            ("client", "is_not", json!(["192.0.2.0/24"]), 0),
            ("client", "is", json!(["0.0.0.0/0"]), 3),
            ("client", "is", json!(["192.0.2.8/32"]), 0),
            ("client", "is", json!(["2001:db8::/32"]), 0),
            ("asn", "is", json!(["AS64500"]), 3),
            ("status", "at_least", json!(["200"]), 3),
            ("status", "at_most", json!(["199"]), 0),
            ("duration", "at_least", json!(["2"]), 3),
            ("score", "at_least", json!(["0"]), 0),
            ("user_agent", "is", json!([""]), 3),
            ("reason", "is", json!(["R"]), 1),
            ("rule", "contains", json!(["942"]), 3),
            ("header:X-App", "is", json!(["One"]), 3),
            ("header:x-other", "is_not", json!([""]), 0),
        ] {
            assert_eq!(
                count(field, op, values.clone()),
                wanted,
                "{field} {op} {values}"
            );
        }
    }

    /// A proxy with a `behavior` block writes one more field. The history
    /// keeps such a record and finds it by the reason of its stage.
    #[test]
    fn a_record_with_the_behavior_field_is_read() {
        let (_dir, history) = history();
        let mut staged = event(NOW - 10, "/login", "allow");
        staged["shadow_reasons"] = json!(["BHV_AUTH_SEEN"]);
        staged["behavior"] = json!({"mode": "shadow", "entity": "ip",
            "scores": {"auth": 50},
            "stage": {"score": "auth", "level": 1, "action": "detect",
                "reason": "BHV_AUTH_SEEN"},
            "signals": [{"id": "auth-failure-burst", "contribution": 50,
                "confidence": 50, "window_s": 60, "evidence": {"samples": 10}}]});
        history.add(&[staged, event(NOW - 20, "/login", "allow")], NOW);
        let filters = json!([{"field": "reason", "op": "is", "values": ["BHV_AUTH_SEEN"]}]);
        let found = ask(&history, json!({"last": 86400, "filters": filters}));
        assert_eq!(found.total, 1);
        assert_eq!(ask(&history, json!({"last": 86400})).total, 2);
        let rows = ask(&history, json!({"last": 86400, "rows": 10}));
        assert_eq!(rows.rows.len(), 2);
        assert_eq!(rows.rows[0]["behavior"]["mode"], "shadow");
        assert_eq!(rows.rows[0]["behavior"]["stage"]["reason"], "BHV_AUTH_SEEN");
        assert_eq!(
            rows.rows[0]["behavior"]["signals"][0]["id"],
            "auth-failure-burst"
        );
    }

    #[test]
    fn a_trace_id_finds_its_request_and_no_other() {
        let (_dir, history) = history();
        let mut first = event(NOW - 10, "/a", "block");
        first["trace"] = json!("a3f09c1b7e24d5c8");
        let mut second = event(NOW - 20, "/b", "allow");
        second["trace"] = json!("a000000000000000");
        // As a proxy wrote it before requests had IDs.
        let old = event(NOW - 30, "/old", "allow");
        history.add(&[first, second, old], NOW);
        let find = |ids: Value| {
            let filters = json!([{"field": "trace", "op": "is", "values": ids}]);
            ask(
                &history,
                json!({"last": 3600, "filters": filters, "rows": 10}),
            )
        };
        let found = find(json!(["a3f09c1b7e24d5c8"]));
        assert_eq!((found.total, found.rows.len()), (1, 1));
        assert_eq!(found.rows[0]["path"], "/a");
        assert_eq!(found.rows[0]["trace"], "a3f09c1b7e24d5c8");
        assert_eq!(
            find(json!(["a3f09c1b7e24d5c8", "a000000000000000"])).total,
            2
        );
        assert_eq!(find(json!(["affffffffffffff0"])).total, 0);
        // IDs are not counted as the most frequent values of a field.
        assert_eq!(ask(&history, json!({"last": 3600})).total, 3);
        assert!(
            !ask(&history, json!({"last": 3600}))
                .top
                .contains_key("trace")
        );
    }

    /// A proxy with a flow writes the flow object of a request. The history
    /// counts, filters and groups the four flow fields from it.
    #[test]
    fn a_flow_record_is_filtered_grouped_and_counted() {
        let (_dir, history) = history();
        let staged = |time: u64, path: &str, decision: &str, flow: Value| {
            let mut one = event(time, path, decision);
            one["flow"] = flow;
            one
        };
        let start = staged(
            NOW - 10,
            "/checkout/start",
            "allow",
            json!({"id":"checkout","step":"start","mode":"shadow",
                "verdict":"start","completed":true,"journey":"a1b2c3d4"}),
        );
        let confirm = staged(
            NOW - 20,
            "/checkout/confirm",
            "allow",
            json!({"id":"checkout","step":"confirm","mode":"shadow",
                "verdict":"pass","completed":true,"journey":"a1b2c3d4"}),
        );
        let refused = staged(
            NOW - 30,
            "/checkout/submit",
            "block",
            json!({"id":"checkout","step":"submit","mode":"enforce",
                "verdict":"reject","cause":"out-of-sequence","completed":false}),
        );
        let plain = event(NOW - 40, "/other", "allow");
        history.add(&[start, confirm, refused, plain], NOW);

        let view = ask(&history, json!({"last": 3600, "group": "flow_step"}));
        assert_eq!(view.total, 4);
        let series: BTreeMap<&str, u64> = view
            .groups
            .iter()
            .filter_map(|s| Some((s.name.as_deref()?, s.total)))
            .collect();
        for (name, total) in [("start", 1), ("confirm", 1), ("submit", 1), ("", 1)] {
            assert_eq!(series[name], total, "{name}");
        }

        let count = |field: &str, op: &str, values: Value| {
            let filters = json!([{"field": field, "op": op, "values": values}]);
            ask(&history, json!({"last": 86400, "filters": filters})).total
        };
        for (field, op, values, wanted) in [
            ("flow", "is", json!(["checkout"]), 3),
            ("flow", "is_not", json!(["checkout"]), 1),
            ("flow", "contains", json!(["CHECK"]), 3),
            ("flow_step", "is", json!(["confirm"]), 1),
            ("flow_step", "is", json!([""]), 1),
            ("flow_verdict", "is", json!(["reject"]), 1),
            ("flow_verdict", "is_not", json!(["start"]), 3),
            ("flow_cause", "is", json!(["out-of-sequence"]), 1),
            ("flow_cause", "is", json!([""]), 3),
        ] {
            assert_eq!(
                count(field, op, values.clone()),
                wanted,
                "{field} {op} {values}"
            );
        }

        let tops = ask(&history, json!({"last": 3600}));
        assert_eq!(tops.top["flow"], [("checkout".to_owned(), 3)]);
        assert_eq!(tops.top["flow_cause"], [("out-of-sequence".to_owned(), 1)]);
        assert_eq!(
            tops.top["flow_verdict"],
            [
                ("pass".to_owned(), 1),
                ("reject".to_owned(), 1),
                ("start".to_owned(), 1)
            ]
        );
        assert_eq!(tops.top["flow_step"].len(), 3);
        assert!(
            tops.top["flow_step"]
                .iter()
                .all(|(name, _)| !name.is_empty())
        );
        let grouped = ask(&history, json!({"last": 3600, "group": "flow_verdict"}));
        assert_eq!(grouped.groups.len(), 4);
        let grouped = ask(&history, json!({"last": 3600, "group": "flow"}));
        assert_eq!(grouped.total, 4);
        assert_eq!(grouped.groups.len(), 2);
        let query: Query =
            serde_json::from_value(json!({"last": 3600, "group": "flow_step"})).unwrap();
        assert!(history.plan(&query, NOW).unwrap().needs_files());
        let query: Query = serde_json::from_value(json!({"last": 3600})).unwrap();
        assert!(!history.plan(&query, NOW).unwrap().needs_files());
    }

    /// A proxy with a list that reports writes the names of the lists that
    /// hold the client. A request can be on several, and counts for each.
    #[test]
    fn the_lists_of_a_request_are_filtered_grouped_and_counted() {
        let (_dir, history) = history();
        let listed = |time: u64, path: &str, lists: Value| {
            let mut one = event(time, path, "allow");
            one["lists"] = lists;
            one
        };
        history.add(
            &[
                listed(NOW - 10, "/two", json!(["feed", "blocked"])),
                listed(NOW - 20, "/one", json!(["feed"])),
                listed(NOW - 30, "/twice", json!(["feed", "feed"])),
                event(NOW - 40, "/none", "allow"),
                // A record that holds no name of a list stays a request.
                listed(
                    NOW - 50,
                    "/hostile",
                    json!(["<script>", "a b", 7, null, "", "x".repeat(300)]),
                ),
                listed(NOW - 60, "/text", json!("feed")),
                listed(NOW - 70, "/object", json!({"feed": true})),
            ],
            NOW,
        );
        let count = |field: &str, op: &str, values: Value| {
            let filters = json!([{"field": field, "op": op, "values": values}]);
            ask(&history, json!({"last": 86400, "filters": filters})).total
        };
        for (op, values, wanted) in [
            ("is", json!(["feed"]), 3),
            ("is", json!(["blocked"]), 1),
            ("is", json!(["feed", "blocked"]), 3),
            ("is", json!([""]), 4),
            ("is_not", json!(["feed"]), 4),
            ("is_not", json!(["blocked"]), 6),
            ("is_not", json!([""]), 3),
            ("contains", json!(["block"]), 1),
            ("is", json!(["<script>"]), 0),
            ("is", json!(["fee"]), 0),
        ] {
            assert_eq!(count("list", op, values.clone()), wanted, "{op} {values}");
        }
        let view = ask(&history, json!({"last": 3600, "group": "list"}));
        assert_eq!(view.total, 7);
        let series: BTreeMap<&str, u64> = view
            .groups
            .iter()
            .filter_map(|s| Some((s.name.as_deref()?, s.total)))
            .collect();
        // The request on two lists is in the series of both.
        assert_eq!(series["feed"], 3);
        assert_eq!(series["blocked"], 1);
        assert_eq!(series[""], 4);
        assert_eq!(series.len(), 3);
        let tops = ask(&history, json!({"last": 3600}));
        assert_eq!(
            tops.top["list"],
            [("feed".to_owned(), 3), ("blocked".to_owned(), 1)]
        );
        // The rows hold the names as the proxy wrote them, and no other.
        let rows = ask(&history, json!({"last": 3600, "rows": 10}));
        assert_eq!(rows.rows[0]["lists"], json!(["feed", "blocked"]));
        // ClickHouse has no column for it, so the files answer.
        let query: Query = serde_json::from_value(json!({"last": 3600, "group": "list"})).unwrap();
        assert!(history.plan(&query, NOW).unwrap().needs_files());
        // More names than a proxy has lists are cut at the bound.
        let (_dir, other) = self::history();
        let many: Vec<String> = (0..40).map(|n| format!("list-{n:02}")).collect();
        other.add(&[listed(NOW - 10, "/many", json!(many))], NOW);
        let tops = ask(&other, json!({"last": 3600}));
        assert_eq!(tops.top["list"].len(), MAX_LISTS);
    }

    /// A flow object of another type, a wrong inner type or a huge text does
    /// not lose the request and does not enter the tables of values.
    #[test]
    fn a_damaged_flow_object_keeps_the_event_and_drops_the_flow() {
        let (_dir, history) = history();
        let mut wrong_type = event(NOW - 10, "/a", "allow");
        wrong_type["flow"] = json!("checkout");
        let mut huge_text = event(NOW - 20, "/b", "allow");
        huge_text["flow"] = json!("f".repeat(10_000));
        let mut huge_fields = event(NOW - 30, "/c", "allow");
        huge_fields["flow"] = json!({
            "id": "a".repeat(10_000),
            "step": "b".repeat(10_000),
            "mode": "shadow",
            "verdict": "p".repeat(10_000),
            "cause": "c".repeat(10_000),
            "completed": true
        });
        let mut wrong_inner = event(NOW - 40, "/d", "allow");
        wrong_inner["flow"] = json!({"id": 42, "step": ["start"], "verdict": null});
        let mut nothing = event(NOW - 50, "/e", "allow");
        nothing["flow"] = Value::Null;
        // The values of a record in the order of its fields are no record.
        let mut a_list = event(NOW - 60, "/f", "allow");
        a_list["flow"] = json!(["checkout", "start", "pass", "forged"]);
        let mut no_id = event(NOW - 70, "/g", "allow");
        no_id["flow"] = json!({"step": "start", "verdict": "pass", "cause": "forged"});
        let mut empty_id = event(NOW - 80, "/h", "allow");
        empty_id["flow"] = json!({"id": "", "step": "start", "verdict": "pass"});
        let mut deep = event(NOW - 90, "/i", "allow");
        deep["flow"] = json!({"id": {"id": {"id": "checkout"}}, "step": {"step": "start"}});
        let all = [
            wrong_type,
            huge_text,
            huge_fields,
            wrong_inner,
            nothing,
            a_list,
            no_id,
            empty_id,
            deep,
        ];
        history.add(&all, NOW);
        let view = ask(&history, json!({"last": 3600, "rows": 20}));
        assert_eq!((view.total, view.stored), (9, 9));
        assert_eq!(view.rows.len(), 9);
        for field in ["flow", "flow_step", "flow_verdict", "flow_cause"] {
            assert!(view.top[field].is_empty(), "{field}");
            let filters = json!([{"field": field, "op": "is", "values": [""]}]);
            let none = ask(&history, json!({"last": 3600, "filters": filters}));
            assert_eq!(none.total, 9, "{field}");
            let grouped = ask(&history, json!({"last": 3600, "group": field}));
            assert_eq!(grouped.groups.len(), 1, "{field}");
            assert_eq!(grouped.groups[0].name.as_deref(), Some(""), "{field}");
        }
        let filters = json!([{"field": "flow", "op": "is", "values": ["checkout"]}]);
        assert_eq!(
            ask(&history, json!({"last": 3600, "filters": filters})).total,
            0
        );
    }

    /// Each text of a flow record is kept at its bound and dropped one byte
    /// above it, and so is a text with a character that no id or word of a
    /// proxy has. An id that is dropped takes the whole record with it.
    #[test]
    fn a_flow_text_is_kept_at_its_bound_and_dropped_above_it() {
        let (_dir, history) = history();
        let most = arkgate_engine::ir::Flow::MAX_ID_BYTES;
        assert_eq!(most, 48);
        let flow = |id: &str, step: &str, verdict: &str, cause: &str| {
            let mut one = event(NOW - 10, "/a", "allow");
            one["flow"] = json!({"id": id, "step": step, "verdict": verdict, "cause": cause});
            one
        };
        let fits = flow(
            &"a".repeat(most),
            &"b".repeat(most),
            &"v".repeat(MAX_FLOW_VERDICT),
            &"c".repeat(MAX_FLOW_CAUSE),
        );
        let over = flow(
            "over",
            &"b".repeat(most + 1),
            &"v".repeat(MAX_FLOW_VERDICT + 1),
            &"c".repeat(MAX_FLOW_CAUSE + 1),
        );
        let long_id = flow(&"a".repeat(most + 1), "start", "pass", "forged");
        let hostile = [
            "Checkout",
            "check out",
            "check\nout",
            "x') OR 1=1 --",
            "<img src=x>",
            "ch\u{0}ck",
            "\u{202e}tuokcehc",
            "checkout\u{e9}",
        ];
        let mut all = vec![fits, over, long_id];
        all.extend(hostile.iter().map(|id| flow(id, "start", "pass", "forged")));
        all.push(flow("odd", "St\u{e9}p", "PASS", "out of sequence"));
        history.add(&all, NOW);

        let view = ask(&history, json!({"last": 3600}));
        assert_eq!(view.total, 12);
        let names = |field: &str| -> Vec<&str> {
            let mut names: Vec<&str> = view.top[field].iter().map(|(n, _)| n.as_str()).collect();
            names.sort_unstable();
            names
        };
        assert_eq!(names("flow"), ["a".repeat(most).as_str(), "odd", "over"]);
        assert_eq!(names("flow_step"), ["b".repeat(most)]);
        assert_eq!(names("flow_verdict"), ["v".repeat(MAX_FLOW_VERDICT)]);
        assert_eq!(names("flow_cause"), ["c".repeat(MAX_FLOW_CAUSE)]);
        // The stored line is untouched: a row shows what the proxy wrote.
        let rows = ask(&history, json!({"last": 3600, "rows": 20}));
        assert_eq!(rows.rows.len(), 12);
    }

    #[test]
    fn mistakes_in_a_question_are_named() {
        let (_dir, history) = history();
        let filter = |field: &str, op: &str, value: &str| json!({"last": 60, "filters": [{"field": field, "op": op, "values": [value]}]});
        for query in [
            json!({}),
            json!({"last": 60, "from": 1}),
            json!({"last": 0}),
            json!({"from": NOW, "to": NOW - 5}),
            json!({"last": 60, "group": "weight"}),
            json!({"last": 60, "filters": [{"field": "path", "op": "is", "values": []}]}),
            filter("body", "is", "x"),
            filter("client", "is", "192.0.2.0/33"),
            filter("status", "at_least", "x"),
            filter("status", "at_least", "inf"),
            json!({"last": 60, "group": "trace"}),
            filter("trace", "is", ""),
            filter("trace", "is", "a3f09c1b7e24d5c"),
            filter("trace", "is", "a3f09c1b7e24d5c80"),
            filter("trace", "is", "A3F09C1B7E24D5C8"),
            filter("trace", "is", "a3f09c1b7e24d5cg"),
            filter("trace", "is", "a3f09c1b7e24d5c8' OR 1=1 --"),
            filter("trace", "is_not", "a3f09c1b7e24d5c8"),
            filter("trace", "contains", "a3f09c1b7e24d5c8"),
            filter("trace", "starts_with", "a3f0"),
        ] {
            let asked = serde_json::from_value(query.clone()).unwrap();
            assert!(history.search(&asked, NOW).is_err(), "{query}");
        }
    }

    #[test]
    fn steps_groups_and_rows_cover_the_period() {
        let (_dir, history) = history();
        let all: Vec<_> = (0..300)
            .map(|n| event(NOW - n * 10, &format!("/{}", n % 60), "allow"))
            .collect();
        history.add(&all, NOW);
        let view = ask(&history, json!({"last": 3600, "group": "path", "rows": 5}));
        assert_eq!((view.step, view.total, view.stored), (30, 300, 300));
        assert_eq!(view.groups.len(), TOP + 1);
        assert_eq!(view.groups.iter().map(|s| s.total).sum::<u64>(), 300);
        let rest = view.groups.last().unwrap();
        assert_eq!((&rest.name, rest.total), (&None, 50));
        let length = ((view.last - view.first) / view.step + 1) as usize;
        assert_eq!(view.decisions[0].values.len(), length);
        assert!(length as u64 <= MAX_STEPS + 1);
        let times: Vec<_> = view
            .rows
            .iter()
            .map(|r| r["timestamp"].as_u64().unwrap())
            .collect();
        assert_eq!(times, [NOW, NOW - 10, NOW - 20, NOW - 30, NOW - 40]);
        assert_eq!(view.top["path"].len(), TOP);
        assert_eq!(view.top["header:x-app"], [("One".to_owned(), 300)]);
        assert_eq!(view.inspection_ms, Some(0.1));
        let range = ask(&history, json!({"from": NOW - 100, "to": NOW - 50}));
        assert_eq!((range.step, range.total), (5, 5));
        for days in [1u64, 7, 31, 366] {
            let seconds = days * 86_400;
            assert!(seconds.div_ceil(step(seconds)) <= MAX_STEPS);
        }
    }

    #[test]
    fn a_busy_hour_is_thinned_out_and_its_sums_stay() {
        let (dir, history) = history();
        let start = NOW - NOW % HOUR;
        let now = start + HOUR - 1;
        for part in 0..5 {
            let all: Vec<_> = (0..4000)
                .map(|n| {
                    event(
                        start + n % 3600,
                        &format!("/{part}"),
                        if n % 1000 == 0 { "block" } else { "allow" },
                    )
                })
                .collect();
            history.add(&all, now);
        }
        let query = serde_json::from_value(json!({"last": 3600})).unwrap();
        let view = history.search(&query, now).unwrap().unwrap();
        assert_eq!(view.total, 20_000);
        assert!(view.stored < 14_000, "{}", view.stored);
        let blocked = view
            .decisions
            .iter()
            .find(|s| s.name.as_deref() == Some("block"));
        assert_eq!(blocked.unwrap().total, 20);
        // A day later less detail is left, after a restart too.
        let later = now + 2 * 86_400;
        let history = History::open(dir.path(), 31).unwrap();
        assert!(history.has("a", start + 3598, 7) && !history.has("a", start + 3600, 7));
        assert!(!history.has("b", start, 7));
        history.add(&[event(later, "/new", "allow")], later);
        let query = serde_json::from_value(json!({"last": 3 * 86_400})).unwrap();
        let view = history.search(&query, later).unwrap().unwrap();
        assert_eq!(view.total, 20_001);
        assert!(view.stored <= OLD as u64 + 30, "{}", view.stored);
        // And at the end nothing is left.
        let end = later + 40 * 86_400;
        history.add(&[event(end, "/new", "allow")], end);
        assert_eq!(history.hours().unwrap(), [end - end % HOUR]);
    }

    #[test]
    fn heavy_lines_keep_their_share() {
        let mut all = vec![event(1, "/heavy", "allow")];
        all[0]["weight"] = json!(900.0);
        all.extend((2..102).map(|n| event(n, "/light", "allow")));
        let kept = thin(all.iter().map(Value::to_string).collect(), 10);
        let sum = |path: &str| -> f64 {
            let seen = kept.iter().filter_map(|l| parse(l));
            seen.filter(|s| s.path.as_deref() == Some(path))
                .map(|s| s.weight())
                .sum()
        };
        assert!((sum("/heavy") + sum("/light") - 1000.0).abs() < 0.001);
        assert!((sum("/heavy") - 900.0).abs() <= 100.0);
    }

    #[test]
    fn damaged_lines_and_wrong_clocks_are_left_out() {
        let (dir, history) = history();
        history.add(
            &[
                event(NOW + 90_000, "/future", "allow"),
                event(5, "/old", "allow"),
                event(NOW - 1, "/a", "allow"),
            ],
            NOW,
        );
        let hour = NOW - 1 - (NOW - 1) % HOUR;
        let path = dir.path().join(format!("history/{hour}.jsonl"));
        let mut file = OpenOptions::new().append(true).open(path).unwrap();
        file.write_all(b"{\"timestamp\": 1\n\xff\xfe").unwrap();
        assert_eq!(ask(&history, json!({"last": 3600})).total, 1);
        // What follows a line that is no text, or that was cut off, counts.
        drop(file);
        history.add(&[event(NOW - 1, "/b", "allow")], NOW);
        assert_eq!(ask(&history, json!({"last": 3600})).total, 2);
    }

    #[test]
    fn a_restart_neither_repeats_nor_loses_requests() {
        let (dir, history) = history();
        let other = |time: u64, number: u64| {
            let mut event = event(time, "/", "allow");
            event["replica"] = json!("b");
            event["request_id"] = json!(number);
            event
        };
        history.add(&[other(NOW - 9, 1), other(NOW - 9, 2)], NOW);
        history.add(&[event(NOW - 2, "/", "allow")], NOW);
        let history = History::open(dir.path(), 31).unwrap();
        // The newest request of another proxy says nothing about this one.
        assert!(history.has("b", NOW - 9, 2) && history.has("b", NOW - 10, 3));
        assert!(!history.has("b", NOW - 9, 3) && !history.has("b", NOW - 5, 1));
    }

    #[test]
    fn old_requests_go_without_new_ones() {
        let dir = tempfile::tempdir().unwrap();
        let history = History::open(dir.path(), 1).unwrap();
        history.add(&[event(NOW, "/", "allow")], NOW);
        let history = History::open(dir.path(), 1).unwrap();
        history.add(&[], NOW + 3 * 86_400);
        assert!(history.hours().unwrap().is_empty());
        let mode = fs::metadata(dir.path().join("history"))
            .unwrap()
            .permissions();
        assert_eq!(mode.mode() & 0o777, 0o700);
    }
}
