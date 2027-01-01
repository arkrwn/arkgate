//! The `traps` block of a policy, and the `answers`
//! block.
//!
//! A trap becomes a rule of the policy: the engine, the audit record, an
//! exception and a test of the policy treat it as any other rule. The
//! rules of the traps run first, before the rules that the policy wrote
//! itself.

use std::collections::HashSet;

use arkgate_config::model as m;
use arkgate_config::trap as t;
use arkgate_engine::canary;
use arkgate_engine::decision::{Action, ReasonCode};
use arkgate_engine::ir;
use arkgate_engine::matcher::{path_is, path_under};

use super::{Compiler, mode, parse_duration_ms};

/// The start of the name of every rule that the block makes.
pub const RULE_PREFIX: &str = "trap.";
/// The start of the reason of every rule that the block makes. No other
/// rule may use it: combined scoring reads a trap from its reason.
pub const REASON_PREFIX: &str = "TRAP_";
pub const DEFAULT_STATUS: u16 = 404;
pub const MAX_PATHS: usize = 256;
pub const MAX_PREFIXES: usize = 64;
pub const MAX_PARAMETERS: usize = 64;
pub const MAX_HEADERS: usize = 32;
pub const MAX_COOKIES: usize = 32;
pub const MAX_DECOYS: usize = 16;
pub const MAX_DECOY_BODY: usize = 4096;
pub const MAX_LURES: usize = 8;
pub const MAX_PATH: usize = 512;
pub const MAX_LURE_PATH: usize = 128;
pub const MAX_LURE_TEXT: usize = 200;
/// The words before the path of a lure in a page that names none.
pub const DEFAULT_LURE_TEXT: &str = "internal diagnostics:";

pub const MAX_ANSWER_BODY: usize = 4096;
pub const MAX_ANSWER_HEADERS: usize = 8;
pub const MAX_ANSWER_KEEP: usize = 16;
/// The longest that a refusal is held, for each of `delay` and `jitter`.
pub const MAX_ANSWER_DELAY_MS: u64 = 2_000;

/// Request headers that a real client sends. A trap on one of them would
/// catch everybody.
const COMMON_HEADERS: [&str; 34] = [
    "accept",
    "accept-charset",
    "accept-encoding",
    "accept-language",
    "authorization",
    "cache-control",
    "connection",
    "content-encoding",
    "content-length",
    "content-type",
    "cookie",
    "dnt",
    "expect",
    "forwarded",
    "host",
    "if-match",
    "if-modified-since",
    "if-none-match",
    "if-range",
    "if-unmodified-since",
    "keep-alive",
    "origin",
    "pragma",
    "priority",
    "range",
    "referer",
    "te",
    "traceparent",
    "tracestate",
    "transfer-encoding",
    "upgrade",
    "upgrade-insecure-requests",
    "user-agent",
    "via",
];

/// Headers of an answer that the proxy writes itself, or that say how the
/// answer is carried.
const OWN_ANSWER_HEADERS: [&str; 11] = [
    "connection",
    "content-encoding",
    "content-length",
    "content-type",
    "date",
    "keep-alive",
    "retry-after",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

/// Whether a text is the name of a header: a token of RFC 9110.
fn token(name: &str) -> bool {
    let part = |byte: u8| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte);
    !name.is_empty() && name.len() <= 64 && name.bytes().all(part)
}

/// Whether a text is a media type with at most one parameter, as an answer
/// of the proxy may name it.
pub(super) fn media_type(value: &str) -> bool {
    let (kind, parameter) = match value.split_once(';') {
        Some((kind, parameter)) => (kind, Some(parameter.trim_start())),
        None => (value, None),
    };
    let word = |text: &str| {
        let part = |byte: u8| byte.is_ascii_alphanumeric() || b"!#$&^_.+-".contains(&byte);
        !text.is_empty() && text.bytes().all(part)
    };
    let typed = kind
        .split_once('/')
        .is_some_and(|(a, b)| word(a) && word(b));
    let parameter = parameter.is_none_or(|text| {
        text.split_once('=')
            .is_some_and(|(a, b)| word(a) && word(b))
    });
    value.len() <= 96 && typed && parameter
}

fn test(predicate: ir::Predicate) -> ir::Condition {
    ir::Condition::Test(predicate)
}

fn path_exact(path: &str) -> ir::Condition {
    test(ir::Predicate::Path {
        matcher: ir::StrMatch::Exact(path.to_string()),
    })
}

fn path_prefix(path: &str) -> ir::Condition {
    test(ir::Predicate::Path {
        matcher: ir::StrMatch::Prefix(path.to_string()),
    })
}

impl Compiler<'_> {
    /// A path of a trap: a place as the engine sees it after it has
    /// normalized the request, so it is written without an encoding.
    fn trap_path(&mut self, path: &str, at: &str, limit: usize) -> bool {
        let problem = if !path.starts_with('/') {
            Some("a path starts with `/`")
        } else if path.len() < 2 {
            Some("`/` is every visit of the site and cannot be a trap")
        } else if path.len() > limit {
            Some("the path is too long")
        } else if !path.bytes().all(|byte| byte.is_ascii_graphic()) {
            Some("a path is printable ASCII without a space")
        } else if path.contains(['?', '#', '%', ';', '\\']) {
            Some(
                "a path is written without `?`, `#`, `%`, `;` and `\\`: it is compared after the request was decoded, and without its query",
            )
        } else if path.contains("//") || path.split('/').any(|part| part == "." || part == "..") {
            Some(
                "a path has no empty segment and no `.` or `..` segment: the request is normalized before it is compared",
            )
        } else {
            None
        };
        if let Some(message) = problem {
            self.error(at, format!("`{path}`: {message}"));
        }
        problem.is_none()
    }

    /// A trap on a place that a route names would catch the clients of
    /// that route.
    fn trap_off_routes(&mut self, policy: &m::Policy, path: &str, prefix: bool, at: &str) {
        for route in &policy.routes {
            let place = route.matcher.path.as_deref();
            let under = route.matcher.path_prefix.as_deref();
            let taken = if prefix {
                place.is_some_and(|place| path_under(path, place))
                    || under.is_some_and(|under| path_under(path, under))
            } else {
                place.is_some_and(|place| path_is(place, path))
            };
            if taken {
                let message = format!(
                    "`{path}` takes requests of the route `{}`: a trap is a place that no client asks for",
                    route.id
                );
                self.error(at, message);
            }
        }
    }

    fn trap_count(&mut self, count: usize, most: usize, at: &str) {
        if count > most {
            self.error(at, format!("at most {most} are allowed, found {count}"));
        }
    }

    /// The rules of the block, in the order in which they run, and the
    /// lures for the proxy.
    pub(super) fn traps(
        &mut self,
        policy: &m::Policy,
        rule_ids: &mut HashSet<String>,
    ) -> (Vec<ir::Rule>, Vec<ir::Lure>) {
        let Some(block) = &policy.traps else {
            return (Vec::new(), Vec::new());
        };
        let status = block.status.unwrap_or(DEFAULT_STATUS);
        self.status(status, 400..=599, "traps.status");
        let mode = mode(block.mode);
        let mut rules = Vec::new();
        let mut add =
            |c: &mut Self, name: &str, when: ir::Condition, action: Action, reason: &str| {
                let id = format!("{RULE_PREFIX}{name}");
                c.unique(rule_ids, "rule", &id, "traps");
                rules.push(ir::Rule {
                    id,
                    mode,
                    when,
                    action,
                    reason: ReasonCode::new(format!("{REASON_PREFIX}{reason}"))
                        .expect("constant is a valid reason code"),
                });
            };
        let stop = Action::Block { status };

        // A canary first: it is the one trap that nobody touches by a
        // slip of the hand.
        self.trap_count(
            block.credentials.len(),
            canary::MAX_VALUES,
            "traps.credentials",
        );
        let mut seen = HashSet::new();
        for (index, value) in block.credentials.iter().enumerate() {
            let at = format!("traps.credentials[{index}]");
            if !canary::valid(value) {
                let message = format!(
                    "a canary is {} to {} characters of A-Z, a-z, 0-9, `.`, `_`, `~` and `-`, at least {} of them different: a shorter or simpler text could be part of an ordinary request",
                    canary::MIN_LEN,
                    canary::MAX_LEN,
                    canary::MIN_DISTINCT
                );
                self.error(&at, message);
            }
            if !seen.insert(value.as_str()) {
                self.error(&at, "the canary is named more than once");
            }
        }
        if !block.credentials.is_empty() {
            let values = block.credentials.clone();
            let when = test(ir::Predicate::Canary { values });
            add(self, "credential", when, stop.clone(), "CREDENTIAL");
        }

        // What follows a lure is caught before anything else of a path.
        let lures = self.lures(policy, block);
        if !lures.is_empty() {
            let places = lures.iter().map(|lure| path_prefix(&lure.path)).collect();
            add(
                self,
                "lure",
                ir::Condition::Any(places),
                stop.clone(),
                "LURE",
            );
        }

        let mut places: Vec<(&str, bool)> = Vec::new();
        self.trap_count(block.decoys.len(), MAX_DECOYS, "traps.decoys");
        for (index, decoy) in block.decoys.iter().enumerate() {
            let at = format!("traps.decoys[{index}]");
            if self.trap_path(&decoy.path, &format!("{at}.path"), MAX_PATH) {
                self.trap_off_routes(policy, &decoy.path, false, &format!("{at}.path"));
            }
            places.push((&decoy.path, false));
            let answer = decoy.status.unwrap_or(200);
            self.status(answer, 200..=599, &format!("{at}.status"));
            if decoy.body.is_empty() || decoy.body.len() > MAX_DECOY_BODY {
                let message = format!("a body is 1 to {MAX_DECOY_BODY} bytes");
                self.error(&format!("{at}.body"), message);
            }
            let kind = decoy.content_type.as_deref().unwrap_or("text/plain");
            if !media_type(kind) {
                let message = format!("`{kind}` is no media type such as `application/json`");
                self.error(&format!("{at}.content-type"), message);
            }
            let action = Action::Respond {
                status: answer,
                body: decoy.body.clone(),
                content_type: Some(kind.to_string()),
            };
            let name = format!("decoy-{}", index + 1);
            add(self, &name, path_exact(&decoy.path), action, "DECOY");
        }

        self.trap_count(block.paths.len(), MAX_PATHS, "traps.paths");
        self.trap_count(block.prefixes.len(), MAX_PREFIXES, "traps.prefixes");
        let mut conditions = Vec::new();
        for (index, path) in block.paths.iter().enumerate() {
            let at = format!("traps.paths[{index}]");
            if self.trap_path(path, &at, MAX_PATH) {
                self.trap_off_routes(policy, path, false, &at);
            }
            places.push((path, false));
            conditions.push(path_exact(path));
        }
        for (index, path) in block.prefixes.iter().enumerate() {
            let at = format!("traps.prefixes[{index}]");
            if self.trap_path(path, &at, MAX_PATH) {
                self.trap_off_routes(policy, path, true, &at);
            }
            places.push((path, true));
            conditions.push(path_prefix(path));
        }
        if !conditions.is_empty() {
            add(
                self,
                "path",
                ir::Condition::Any(conditions),
                stop.clone(),
                "PATH",
            );
        }
        // A place that is named twice is a slip, and under a decoy it would
        // hide which of the two answers.
        let mut seen = HashSet::new();
        for (path, prefix) in &places {
            if !seen.insert((path.to_ascii_lowercase(), *prefix)) {
                self.error("traps", format!("`{path}` is named more than once"));
            }
        }

        self.trap_count(block.parameters.len(), MAX_PARAMETERS, "traps.parameters");
        let mut seen = HashSet::new();
        let mut conditions = Vec::new();
        for (index, name) in block.parameters.iter().enumerate() {
            let at = format!("traps.parameters[{index}]");
            let part = |byte: u8| byte.is_ascii_alphanumeric() || b"_.-[]".contains(&byte);
            if name.is_empty() || name.len() > 64 || !name.bytes().all(part) {
                let message = format!(
                    "`{name}`: the name of a parameter is 1 to 64 characters of A-Z, a-z, 0-9, `_`, `.`, `-`, `[` and `]`"
                );
                self.error(&at, message);
            }
            if !seen.insert(name.as_str()) {
                self.error(&at, format!("`{name}` is named more than once"));
            }
            conditions.push(test(ir::Predicate::Query {
                name: name.clone(),
                matcher: ir::ValueMatch::Present,
            }));
        }
        if !conditions.is_empty() {
            add(
                self,
                "parameter",
                ir::Condition::Any(conditions),
                stop.clone(),
                "PARAMETER",
            );
        }

        self.trap_count(block.headers.len(), MAX_HEADERS, "traps.headers");
        let mut seen = HashSet::new();
        let mut conditions = Vec::new();
        for (index, name) in block.headers.iter().enumerate() {
            let at = format!("traps.headers[{index}]");
            let lower = name.to_ascii_lowercase();
            if !token(name) {
                self.error(&at, format!("`{name}` is no name of a header"));
            } else if COMMON_HEADERS.contains(&lower.as_str())
                || lower.starts_with("sec-")
                || self.reserved.contains(&lower)
            {
                let message = format!(
                    "`{name}` is a header that real clients or the proxy itself send: a trap on it would catch everybody"
                );
                self.error(&at, message);
            }
            if !seen.insert(lower.clone()) {
                self.error(&at, format!("`{name}` is named more than once"));
            }
            conditions.push(test(ir::Predicate::Header {
                name: lower,
                matcher: ir::ValueMatch::Present,
            }));
        }
        if !conditions.is_empty() {
            add(
                self,
                "header",
                ir::Condition::Any(conditions),
                stop.clone(),
                "HEADER",
            );
        }

        self.trap_count(block.cookies.len(), MAX_COOKIES, "traps.cookies");
        let mut seen = HashSet::new();
        let mut names = Vec::new();
        for (index, name) in block.cookies.iter().enumerate() {
            let at = format!("traps.cookies[{index}]");
            let part = |byte: u8| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte);
            if name.is_empty() || name.len() > 64 || !name.bytes().all(part) {
                let message = format!(
                    "`{name}`: the name of a cookie is 1 to 64 characters of A-Z, a-z, 0-9, `_`, `.` and `-`"
                );
                self.error(&at, message);
            } else {
                names.push(name.replace('.', "\\."));
            }
            if !seen.insert(name.as_str()) {
                self.error(&at, format!("`{name}` is named more than once"));
            }
        }
        if !names.is_empty() {
            // The name of a cookie, at the start of the header or behind a
            // semicolon, and in front of its `=`.
            let source = format!("(?:^|;)[ \\t]*(?:{})[ \\t]*=", names.join("|"));
            let when = test(ir::Predicate::Header {
                name: "cookie".to_string(),
                matcher: ir::ValueMatch::Value(ir::StrMatch::Regex(
                    self.pattern(&source, "traps.cookies"),
                )),
            });
            add(self, "cookie", when, stop, "COOKIE");
        }

        if rules.is_empty() {
            self.error("traps", "the block has no trap: name a `path`, a `prefix`, a `parameter`, a `header`, a `cookie`, a `credential`, a `decoy` or a `lure`");
        }
        (rules, lures)
    }

    fn lures(&mut self, policy: &m::Policy, block: &t::Traps) -> Vec<ir::Lure> {
        self.trap_count(block.lures.len(), MAX_LURES, "traps.lures");
        let mut seen = HashSet::new();
        let mut names = HashSet::new();
        let mut lures = Vec::new();
        for (index, lure) in block.lures.iter().enumerate() {
            let at = format!("traps.lures[{index}]");
            let path = &lure.path;
            let part = |byte: u8| byte.is_ascii_alphanumeric() || b"/_.-".contains(&byte);
            if !self.trap_path(path, &format!("{at}.path"), MAX_LURE_PATH) {
                // The cause is said.
            } else if path.len() < 4 || !path.ends_with('/') || !path.bytes().all(part) {
                let message = format!(
                    "`{path}`: the path of a lure is 4 to {MAX_LURE_PATH} characters of A-Z, a-z, 0-9, `/`, `_`, `.` and `-`, and ends with `/`: what the proxy plants is this path and a word behind it"
                );
                self.error(&format!("{at}.path"), message);
            } else {
                self.trap_off_routes(policy, path, true, &format!("{at}.path"));
            }
            if !seen.insert(path.to_ascii_lowercase()) {
                self.error(
                    &format!("{at}.path"),
                    format!("`{path}` is the path of two lures"),
                );
            }
            let (kind, name, text) = match lure.kind {
                t::LureKind::Header => {
                    let name = lure
                        .name
                        .as_deref()
                        .unwrap_or_default()
                        .to_ascii_lowercase();
                    if lure.name.is_none() {
                        self.error(&at, "a lure in a header needs a `name`");
                    } else if !token(&name) {
                        self.error(
                            &format!("{at}.name"),
                            format!("`{name}` is no name of a header"),
                        );
                    } else if OWN_ANSWER_HEADERS.contains(&name.as_str())
                        || self.reserved.contains(&name)
                        || !names.insert(name.clone())
                    {
                        let message = format!(
                            "`{name}` is a header that the proxy writes itself, or the header of another lure"
                        );
                        self.error(&format!("{at}.name"), message);
                    }
                    if lure.text.is_some() {
                        self.error(&format!("{at}.text"), "`text` is for a lure in a page");
                    }
                    (ir::LureKind::Header, Some(name), None)
                }
                t::LureKind::Html => {
                    if lure.name.is_some() {
                        self.error(&format!("{at}.name"), "`name` is for a lure in a header");
                    }
                    let text = lure.text.as_deref().unwrap_or(DEFAULT_LURE_TEXT);
                    let plain = |byte: u8| byte == b' ' || byte.is_ascii_graphic();
                    if text.is_empty()
                        || text.len() > MAX_LURE_TEXT
                        || !text.bytes().all(plain)
                        || text.contains(['<', '>'])
                        || text.contains("--")
                    {
                        let message = format!(
                            "the words of a lure are 1 to {MAX_LURE_TEXT} characters of printable ASCII without `<`, `>` and `--`: they stand in a comment of a page"
                        );
                        self.error(&format!("{at}.text"), message);
                    }
                    (ir::LureKind::Html, None, Some(text.to_string()))
                }
                t::LureKind::Robots => {
                    if lure.name.is_some() {
                        self.error(&format!("{at}.name"), "`name` is for a lure in a header");
                    }
                    if lure.text.is_some() {
                        self.error(&format!("{at}.text"), "`text` is for a lure in a page");
                    }
                    (ir::LureKind::Robots, None, None)
                }
            };
            lures.push(ir::Lure {
                kind,
                path: path.clone(),
                name,
                text,
            });
        }
        lures
    }

    pub(super) fn answers(&mut self, policy: &m::Policy) -> Option<ir::Answers> {
        let block = policy.answers.as_ref()?;
        if let Some(status) = block.status {
            self.status(status, 400..=599, "answers.status");
        }
        self.trap_count(block.keep.len(), MAX_ANSWER_KEEP, "answers.keep");
        let mut keep = block.keep.clone();
        for (index, status) in block.keep.iter().enumerate() {
            self.status(*status, 400..=599, &format!("answers.keep[{index}]"));
        }
        keep.sort_unstable();
        keep.dedup();
        if keep.len() != block.keep.len() {
            self.error("answers.keep", "a status is named more than once");
        }
        if block.status.is_none() && !keep.is_empty() {
            self.error(
                "answers.keep",
                "`keep` names what `status` leaves as it is, and the block has no `status`",
            );
        }
        if let Some(body) = &block.body
            && (body.is_empty() || body.len() > MAX_ANSWER_BODY)
        {
            self.error(
                "answers.body",
                format!("a body is 1 to {MAX_ANSWER_BODY} bytes"),
            );
        }
        match &block.content_type {
            Some(_) if block.body.is_none() => {
                self.error("answers.content-type", "a media type needs a `body`");
            }
            Some(kind) if !media_type(kind) => {
                let message = format!("`{kind}` is no media type such as `application/json`");
                self.error("answers.content-type", message);
            }
            _ => {}
        }
        self.trap_count(block.headers.len(), MAX_ANSWER_HEADERS, "answers.headers");
        let mut seen = HashSet::new();
        let mut headers = Vec::new();
        for (index, header) in block.headers.iter().enumerate() {
            let at = format!("answers.headers[{index}]");
            let name = header.name.to_ascii_lowercase();
            if !token(&name) {
                self.error(&at, format!("`{}` is no name of a header", header.name));
            } else if OWN_ANSWER_HEADERS.contains(&name.as_str()) || self.reserved.contains(&name) {
                let message = format!("`{}` is a header that the proxy writes itself", header.name);
                self.error(&at, message);
            }
            if !seen.insert(name.clone()) {
                self.error(&at, format!("`{}` is set more than once", header.name));
            }
            let plain = |byte: u8| byte == b' ' || byte == b'\t' || byte.is_ascii_graphic();
            let value = header.value.as_str();
            if value.is_empty()
                || value.len() > 256
                || !value.bytes().all(plain)
                || value.trim() != value
            {
                self.error(&at, "the value of a header is 1 to 256 characters of printable ASCII, without a space at its start or end");
            }
            headers.push((name, value.to_string()));
        }
        let held = |c: &mut Self, text: &Option<String>, at: &str| -> u32 {
            let Some(text) = text else { return 0 };
            // A wait of nothing is how a face says that it holds a refusal
            // for the random time alone: the node of the two is `delay`.
            if at == "answers.delay" && matches!(text.as_str(), "0ms" | "0s") {
                return 0;
            }
            match parse_duration_ms(text) {
                Ok(ms) if ms <= MAX_ANSWER_DELAY_MS => ms as u32,
                Ok(_) => {
                    let message = format!(
                        "at most {MAX_ANSWER_DELAY_MS} ms: a refusal that is held is a connection that is held"
                    );
                    c.error(at, message);
                    0
                }
                Err(message) => {
                    c.error(at, message);
                    0
                }
            }
        };
        let delay_ms = held(self, &block.delay, "answers.delay");
        let jitter_ms = held(self, &block.jitter, "answers.jitter");
        let answers = ir::Answers {
            status: block.status,
            keep,
            body: block.body.clone(),
            content_type: block.content_type.clone(),
            headers,
            delay_ms,
            jitter_ms,
        };
        if answers == ir::Answers::default() {
            self.error(
                "answers",
                "the block sets nothing: name a `status`, a `body`, a `header` or a `delay`",
            );
        }
        Some(answers)
    }
}
