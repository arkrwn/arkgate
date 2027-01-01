//! Validation and compilation of the configuration model.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::{Component, Path};

use arkgate_config::model as m;
use arkgate_engine::decision::{Action, Mode, ReasonCode};
use arkgate_engine::matcher::Matcher;
use arkgate_engine::{CompiledPolicy, EngineError, ir};
use ipnet::IpNet;
use serde_json::Value;

use crate::error::{Diagnostic, PolicyError};

pub mod agents;
mod behavior;
mod flow;
mod given;
mod grpc;
mod packs;
mod prompts;
mod scoring;
mod shapes;
pub mod traps;

/// Only canonical serialized web origins. No URL parser or normalization
/// runs on the request path.
fn web_origin(origin: &str) -> bool {
    let Some((scheme, authority)) = origin.split_once("://") else {
        return false;
    };
    let default = match scheme {
        "http" => 80,
        "https" => 443,
        _ => return false,
    };
    let host = match authority.rsplit_once(':') {
        Some((host, port)) if !authority.ends_with(']') => {
            if !port
                .parse::<u16>()
                .is_ok_and(|n| n != default && n.to_string() == port)
            {
                return false;
            }
            host
        }
        _ => authority,
    };
    if let Some(ip) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        return ip
            .parse::<std::net::Ipv6Addr>()
            .is_ok_and(|v| v.to_string() == ip);
    }
    if host
        .rsplit('.')
        .next()
        .is_some_and(|s| s.bytes().all(|c| c.is_ascii_digit()))
    {
        return host.parse::<std::net::Ipv4Addr>().is_ok();
    }
    host.len() <= 253
        && host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        })
}

/// Depth used when a body section does not set `max-depth`.
pub const DEFAULT_MAX_DEPTH: u16 = 32;

/// Largest CRS import report that is read, in bytes.
const MAX_CRS_BYTES: u64 = 16 << 20;

/// Largest schema file that is read, in bytes.
pub const MAX_SCHEMA_BYTES: u64 = 1 << 20;

/// Deepest nesting accepted inside a schema file.
pub const MAX_SCHEMA_DEPTH: usize = 32;

/// Headers that a route rewrite must not change.
fn forbidden_header(name: &str) -> bool {
    name.starts_with(':')
        || matches!(
            name,
            "connection"
                | "keep-alive"
                | "proxy-authenticate"
                | "proxy-authorization"
                | "te"
                | "trailer"
                | "transfer-encoding"
                | "upgrade"
                | "content-length"
                | "host"
        )
}

/// Validates a policy and compiles it to the engine representation.
///
/// `base_dir` is the directory that relative schema paths resolve against.
/// All problems are collected and returned together.
pub fn compile(policy: &m::Policy, base_dir: &Path) -> Result<CompiledPolicy, PolicyError> {
    compile_with_warnings(policy, base_dir).map(|(compiled, _)| compiled)
}

/// Validates and compiles a policy, and returns the warnings beside it.
///
/// A warning is a policy that compiles and keeps its hash, but that is
/// likely a mistake of its author. An error still fails the compile.
pub fn compile_with_warnings(
    policy: &m::Policy,
    base_dir: &Path,
) -> Result<(CompiledPolicy, Vec<Diagnostic>), PolicyError> {
    let mut c = Compiler {
        base_dir,
        diagnostics: Vec::new(),
        warnings: Vec::new(),
        crs_default: None,
        crs_levels: Vec::new(),
        has_behavior: policy.behavior.is_some(),
        ordered: behavior::ordered(policy),
        reserved: [
            "x-forwarded-for",
            "forwarded",
            "x-real-ip",
            "true-client-ip",
            "cf-connecting-ip",
            "cf-connecting-ipv6",
            "x-client-ip",
            "x-arkgate-client-ip",
            "x-arkgate-trace",
        ]
        .into_iter()
        .map(str::to_owned)
        .chain(
            policy
                .trust
                .iter()
                .filter_map(|ingress| match &ingress.client_ip {
                    m::ClientIpSource::Header(name) => Some(name.to_ascii_lowercase()),
                    m::ClientIpSource::ForwardedFor { .. } => None,
                }),
        )
        .collect(),
    };
    let compiled = c.policy(policy);
    if c.diagnostics.is_empty() {
        Ok((compiled, c.warnings))
    } else {
        Err(PolicyError::Invalid(c.diagnostics))
    }
}

/// Parses a duration such as `"5ms"`, `"30s"`, `"1m"`, or `"2h"` into milliseconds.
pub fn parse_duration_ms(text: &str) -> Result<u64, String> {
    let split = text
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(text.len());
    let (digits, unit) = text.split_at(split);
    let factor: u64 = match unit {
        "ms" => 1,
        "s" => 1_000,
        "m" => 60_000,
        "h" => 3_600_000,
        _ => {
            return Err(format!(
                "invalid duration `{text}`, expected a whole number followed by ms, s, m, or h"
            ));
        }
    };
    let value: u64 = digits.parse().map_err(|_| {
        format!("invalid duration `{text}`, expected a whole number before the unit")
    })?;
    let ms = value
        .checked_mul(factor)
        .ok_or_else(|| format!("duration `{text}` is too large"))?;
    if ms == 0 {
        return Err(format!("duration `{text}` must be greater than zero"));
    }
    Ok(ms)
}

/// Converts a `YYYY-MM-DD` date into the Unix time at which that day ends in UTC.
pub fn parse_expiry(text: &str) -> Result<u64, String> {
    let invalid = || format!("invalid date `{text}`, expected YYYY-MM-DD");
    let bytes = text.as_bytes();
    if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return Err(invalid());
    }
    let number = |range: std::ops::Range<usize>| -> Result<i64, String> {
        let part = &text[range];
        if part.bytes().all(|b| b.is_ascii_digit()) {
            part.parse().map_err(|_| invalid())
        } else {
            Err(invalid())
        }
    };
    let (year, month, day) = (number(0..4)?, number(5..7)?, number(8..10)?);
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let days_in_month = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return Err(invalid()),
    };
    if year < 1970 || day < 1 || day > days_in_month {
        return Err(invalid());
    }
    // Days since 1970-01-01, from the civil calendar.
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let year_of_era = y.rem_euclid(400);
    let shifted_month = (month + 9) % 12;
    let day_of_year = (153 * shifted_month + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let days = era * 146_097 + day_of_era - 719_468;
    Ok(((days + 1) * 86_400) as u64)
}

struct Compiler<'a> {
    base_dir: &'a Path,
    diagnostics: Vec<Diagnostic>,
    warnings: Vec<Diagnostic>,
    /// The CRS setting of routes that do not set their own.
    crs_default: Option<ir::CrsRoute>,
    /// Where each CRS setting names its detection level, and the level.
    crs_levels: Vec<(String, u8)>,
    /// Whether the policy has a `behavior` block for a route to refer to.
    has_behavior: bool,
    /// The names of the routes of the order of the `behavior` block: such a
    /// route is counted without a `behavior` node of its own.
    ordered: HashSet<String>,
    /// Headers that Arkgate writes itself, so a rewrite must not set them.
    reserved: HashSet<String>,
}

/// What a condition may refer to in its position.
#[derive(Clone, Copy, PartialEq)]
enum BodyAccess {
    Available,
    /// The route has no body section.
    NoBodySection,
    /// Global rules and exceptions are evaluated without a parsed body.
    NotInThisPosition,
}

impl Compiler<'_> {
    fn error(&mut self, location: &str, message: impl Into<String>) {
        self.diagnostics.push(Diagnostic {
            location: location.to_string(),
            message: message.into(),
        });
    }

    fn warning(&mut self, location: &str, message: impl Into<String>) {
        self.warnings.push(Diagnostic {
            location: location.to_string(),
            message: message.into(),
        });
    }

    fn unique(&mut self, seen: &mut HashSet<String>, kind: &str, id: &str, location: &str) {
        if id.is_empty() {
            self.error(location, format!("{kind} identifier must not be empty"));
        } else if !seen.insert(id.to_string()) {
            self.error(location, format!("duplicate {kind} identifier `{id}`"));
        }
    }

    fn policy(&mut self, policy: &m::Policy) -> CompiledPolicy {
        if policy.schema_version != arkgate_config::SCHEMA_VERSION {
            self.error(
                "schema-version",
                format!(
                    "unsupported schema-version {}, this build reads schema-version {}",
                    policy.schema_version,
                    arkgate_config::SCHEMA_VERSION
                ),
            );
        }

        let mut lists = HashMap::new();
        let mut list_ids = HashSet::new();
        for group in &policy.cidr_lists {
            let location = format!("cidr-lists[{}]", group.id);
            self.unique(&mut list_ids, "CIDR list", &group.id, &location);
            lists.insert(group.id.as_str(), self.cidrs(&group.networks, &location));
        }
        let mut ingress_ids = HashSet::new();
        let trust = policy
            .trust
            .iter()
            .map(|ingress| {
                let location = format!("trust[{}]", ingress.id);
                self.unique(&mut ingress_ids, "ingress", &ingress.id, &location);
                self.ingress(ingress, &location, &lists)
            })
            .collect();

        let (mut route_ids, mut rule_ids, mut limit_ids) =
            (HashSet::new(), HashSet::new(), HashSet::new());

        // The rules of the traps run first: a request that
        // touches one is said to have done so, whatever else it is.
        let (mut rules, lures) = self.traps(policy, &mut rule_ids);
        rules.extend(policy.rules.iter().map(|rule| {
            let location = format!("rules[{}]", rule.id);
            self.unique(&mut rule_ids, "rule", &rule.id, &location);
            self.rule(rule, &location, BodyAccess::NotInThisPosition)
        }));
        // The rules of the packs run after the rules that the policy wrote
        // itself. A policy without the block gets none.
        rules.extend(self.packs(&policy.packs, &mut rule_ids));

        self.crs_default = policy
            .crs_default
            .as_ref()
            .map(|crs| self.crs_route(crs, "crs-default"));
        if policy.crs.is_none() && policy.crs_default.is_some() {
            self.error("crs-default", "the policy has no top level `crs` program");
        }
        let routes = policy
            .routes
            .iter()
            .map(|route| {
                let location = format!("routes[{}]", route.id);
                self.unique(&mut route_ids, "route", &route.id, &location);
                self.route(route, &location, &mut rule_ids, &mut limit_ids)
            })
            .collect();

        let mut exception_ids = HashSet::new();
        let exceptions = policy
            .exceptions
            .iter()
            .map(|exception| {
                let location = format!("exceptions[{}]", exception.id);
                self.unique(&mut exception_ids, "exception", &exception.id, &location);
                if !rule_ids.contains(&exception.rule) {
                    self.error(
                        &format!("{location}.rule"),
                        format!("rule `{}` does not exist", exception.rule),
                    );
                }
                if exception.owner.trim().is_empty() {
                    self.error(&format!("{location}.owner"), "owner must not be empty");
                }
                let expires_at = match parse_expiry(&exception.expires) {
                    Ok(value) => value,
                    Err(message) => {
                        self.error(&format!("{location}.expires"), message);
                        0
                    }
                };
                ir::Exception {
                    id: exception.id.clone(),
                    rule: exception.rule.clone(),
                    when: self.condition(
                        &exception.when,
                        &format!("{location}.when"),
                        BodyAccess::NotInThisPosition,
                    ),
                    expires_at,
                    owner: exception.owner.clone(),
                }
            })
            .collect();

        let crs = policy
            .crs
            .as_ref()
            .and_then(|path| self.crs_program(path, "crs"))
            .map(|(program, imported)| {
                // A level that the report lacks would run fewer rules than
                // the policy asks for.
                for (location, level) in std::mem::take(&mut self.crs_levels) {
                    if level > imported {
                        let message =
                            format!("the CRS report was imported at paranoia level {imported}");
                        self.error(&location, message);
                    }
                }
                program
            });
        if policy.crs.is_none() {
            for route in policy.routes.iter().filter(|route| route.crs.is_some()) {
                self.error(
                    &format!("routes[{}].crs", route.id),
                    "the policy has no top level `crs` program",
                );
            }
        }

        CompiledPolicy {
            schema_version: policy.schema_version,
            trust,
            routes,
            rules,
            exceptions,
            crs,
            behavior: self.behavior(policy),
            scoring: self.scoring(policy),
            flows: self.flows(policy),
            lures,
            answers: self.answers(policy),
            agents: self.agents(policy),
            given: self.given(policy),
            shapes: self.shapes(policy),
            prompts: self.prompts(policy),
        }
    }

    fn cidrs(&mut self, values: &[String], location: &str) -> Vec<IpNet> {
        if values.is_empty() {
            self.error(location, "at least one network is required");
        }
        values
            .iter()
            .filter_map(|text| {
                let parsed = text
                    .parse::<IpNet>()
                    .ok()
                    .or_else(|| text.parse::<IpAddr>().ok().map(IpNet::from));
                if parsed.is_none() {
                    self.error(location, format!("invalid network `{text}`"));
                }
                parsed.map(|net| net.trunc())
            })
            .collect()
    }

    fn header_name(&mut self, name: &str, location: &str) -> String {
        let valid = !name.is_empty()
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b));
        if !valid {
            self.error(location, format!("invalid header name `{name}`"));
        }
        name.to_ascii_lowercase()
    }

    fn path_prefix(&mut self, value: &str, location: &str) -> String {
        if !value.starts_with('/') {
            self.error(location, "a path prefix must start with `/`");
        }
        if value.len() > 1024 {
            self.error(location, "a path prefix is at most 1024 bytes");
        }
        if value.chars().any(char::is_control) {
            self.error(location, "a path prefix has no control characters");
        }
        if value.split('/').any(|segment| segment == "..") {
            self.error(location, "a path prefix has no `..` segment");
        }
        value.to_owned()
    }

    fn methods(&mut self, values: &[String], location: &str) -> Vec<String> {
        values
            .iter()
            .map(|method| {
                if method.is_empty() || !method.bytes().all(|b| b.is_ascii_alphabetic()) {
                    self.error(location, format!("invalid method `{method}`"));
                }
                method.to_ascii_uppercase()
            })
            .collect()
    }

    fn pointer(&mut self, pointer: &str, location: &str) {
        let mut valid = pointer.is_empty() || pointer.starts_with('/');
        let mut chars = pointer.chars();
        while let Some(c) = chars.next() {
            if c == '~' && !matches!(chars.next(), Some('0' | '1')) {
                valid = false;
            }
        }
        if !valid {
            self.error(location, format!("invalid JSON Pointer `{pointer}`"));
        }
    }

    fn status(&mut self, status: u16, range: std::ops::RangeInclusive<u16>, location: &str) {
        if !range.contains(&status) {
            self.error(
                location,
                format!(
                    "status {status} is outside {} to {}",
                    range.start(),
                    range.end()
                ),
            );
        }
    }

    fn duration(&mut self, text: &str, location: &str) -> u64 {
        parse_duration_ms(text).unwrap_or_else(|message| {
            self.error(location, message);
            1
        })
    }

    fn pattern(&mut self, source: &str, location: &str) -> ir::Pattern {
        let pattern = ir::Pattern {
            source: source.to_string(),
        };
        match Matcher::new(&ir::StrMatch::Regex(pattern.clone())) {
            Ok(_) => {}
            Err(EngineError::InvalidPattern { message, .. }) => {
                self.error(location, format!("invalid pattern `{source}`: {message}"));
            }
            Err(other) => self.error(location, other.to_string()),
        }
        pattern
    }

    fn ingress(
        &mut self,
        ingress: &m::Ingress,
        location: &str,
        lists: &HashMap<&str, Vec<IpNet>>,
    ) -> ir::Ingress {
        ir::Ingress {
            id: ingress.id.clone(),
            peer_cidrs: match &ingress.peer_cidrs {
                m::PeerCidrs::Inline(values) => {
                    self.cidrs(values, &format!("{location}.peer-cidrs"))
                }
                m::PeerCidrs::Named { list } => {
                    lists.get(list.as_str()).cloned().unwrap_or_else(|| {
                        self.error(
                            &format!("{location}.peer-cidrs"),
                            format!("unknown CIDR list `{list}`"),
                        );
                        Vec::new()
                    })
                }
            },
            mtls_required: ingress.mtls_required,
            client_ip: match &ingress.client_ip {
                m::ClientIpSource::Header(name) => ir::ClientIpSource::Header {
                    name: self.header_name(name, &format!("{location}.client-ip")),
                },
                m::ClientIpSource::ForwardedFor { trusted_hops } => {
                    ir::ClientIpSource::ForwardedFor {
                        trusted_hops: *trusted_hops,
                    }
                }
            },
        }
    }

    fn route(
        &mut self,
        route: &m::Route,
        location: &str,
        rule_ids: &mut HashSet<String>,
        limit_ids: &mut HashSet<String>,
    ) -> ir::Route {
        let match_location = format!("{location}.match");
        let path = match (&route.matcher.path, &route.matcher.path_prefix) {
            (Some(_), Some(_)) => {
                self.error(&match_location, "set only one of `path` and `path-prefix`");
                ir::PathMatch::Any
            }
            (Some(path), None) => {
                self.route_path(path, &match_location);
                ir::PathMatch::Exact(path.clone())
            }
            (None, Some(prefix)) => {
                self.route_path(prefix, &match_location);
                ir::PathMatch::Prefix(prefix.clone())
            }
            (None, None) => ir::PathMatch::Any,
        };
        if let Some(host) = &route.matcher.host
            && (host.is_empty() || host.contains(['/', ' ', '@']))
        {
            self.error(&match_location, format!("invalid host `{host}`"));
        }
        if route.upstream.trim().is_empty() {
            self.error(
                &format!("{location}.upstream"),
                "upstream must not be empty",
            );
        }

        let body = route
            .body
            .as_ref()
            .map(|body| self.body(body, &format!("{location}.body")));
        let access = if body.is_some() {
            BodyAccess::Available
        } else {
            BodyAccess::NoBodySection
        };

        let rules = route
            .rules
            .iter()
            .map(|rule| {
                let rule_location = format!("{location}.rules[{}]", rule.id);
                self.unique(rule_ids, "rule", &rule.id, &rule_location);
                self.rule(rule, &rule_location, access)
            })
            .collect();
        let rate_limits = route
            .rate_limits
            .iter()
            .map(|limit| {
                let limit_location = format!("{location}.rate-limits[{}]", limit.id);
                self.unique(limit_ids, "rate limit", &limit.id, &limit_location);
                self.rate_limit(limit, &limit_location, access)
            })
            .collect();

        let compiled = ir::Route {
            id: route.id.clone(),
            matcher: ir::RouteMatch {
                // A request host loses the dot at its end before it is
                // compared, so a route written with one would never match.
                host: route.matcher.host.as_ref().map(|h| {
                    let host = h.to_ascii_lowercase();
                    host.strip_suffix('.').map(str::to_owned).unwrap_or(host)
                }),
                methods: self.methods(&route.matcher.methods, &match_location),
                path,
            },
            upstream: route.upstream.clone(),
            on_engine_error: match route.on_engine_error {
                m::FailPolicy::FailOpen => ir::FailPolicy::FailOpen,
                m::FailPolicy::FailClosed => ir::FailPolicy::FailClosed,
            },
            body,
            rules,
            rate_limits,
            cors: route.cors.as_ref().map(|c| {
                let field = format!("{location}.cors");
                if !route.matcher.methods.is_empty()
                    && !route
                        .matcher
                        .methods
                        .iter()
                        .any(|v| v.eq_ignore_ascii_case("OPTIONS"))
                {
                    self.error(&field, "a CORS route must match OPTIONS");
                }
                if c.methods.is_empty() || c.origins.is_empty() {
                    self.error(&field, "origins and methods must not be empty");
                }
                for list in [&c.origins, &c.methods, &c.headers, &c.expose] {
                    if list.len() > 32 || list.iter().any(|s| s.len() > 255) {
                        self.error(&field, "at most 32 items per list and 255 bytes per item");
                    }
                }
                for origin in &c.origins {
                    if origin == "*" {
                        if c.credentials || c.origins.len() != 1 {
                            self.error(
                                &field,
                                "wildcard origin requires a single origin and no credentials",
                            );
                        }
                    } else if !web_origin(origin) {
                        self.error(
                            &field,
                            "expected an exact lowercase HTTP(S) origin without a default port",
                        );
                    }
                }
                if c.max_age > 86400 {
                    self.error(&field, "max-age must be at most 86400 seconds");
                }
                let mut names = |values: &[String]| {
                    values
                        .iter()
                        .map(|v| {
                            if v == "*" {
                                self.error(&field, "expected explicit header names");
                            }
                            self.header_name(v, &field)
                        })
                        .collect()
                };
                Box::new(ir::Cors {
                    origins: c.origins.clone(),
                    headers: names(&c.headers),
                    expose: names(&c.expose),
                    methods: self.methods(&c.methods, &field),
                    credentials: c.credentials,
                    max_age: c.max_age,
                })
            }),
            crs: match &route.crs {
                Some(crs) => {
                    if route.crs_off {
                        self.error(location, "`crs` and `crs-off` cannot both be set");
                    }
                    Some(self.crs_route(crs, &format!("{location}.crs")))
                }
                None if route.crs_off => None,
                None => self.crs_default.clone(),
            },
            rewrite: route.rewrite.as_ref().map(|r| {
                let field = format!("{location}.rewrite");
                let mut headers = Vec::new();
                let mut seen = std::collections::HashSet::new();
                let mut total = 0usize;
                for edit in &r.request_headers {
                    let name = self.header_name(&edit.name, &field);
                    if !seen.insert(name.clone()) {
                        self.error(&field, format!("header `{name}` appears more than once"));
                    }
                    // Some upstreams read an underscore as a dash, so a name
                    // is refused in that spelling too.
                    let plain = name.replace('_', "-");
                    if forbidden_header(&plain)
                        || self.reserved.iter().any(|r| r.replace('_', "-") == plain)
                    {
                        self.error(&field, format!("header `{name}` cannot be rewritten"));
                    }
                    match (&edit.set, edit.remove) {
                        (Some(value), false) => {
                            if value.len() > 1024 || value.chars().any(char::is_control) {
                                self.error(
                                    &field,
                                    "a header value is at most 1024 bytes and has no control characters",
                                );
                            }
                            total += value.len();
                            headers.push(ir::HeaderEdit::Set {
                                name,
                                value: value.clone(),
                            });
                        }
                        (None, true) => headers.push(ir::HeaderEdit::Remove { name }),
                        _ => self.error(
                            &field,
                            "a request header needs exactly one of `set` or `remove`",
                        ),
                    }
                }
                if headers.len() > 16 {
                    self.error(&field, "at most 16 request headers");
                }
                if total > 8192 {
                    self.error(&field, "at most 8 KiB of header values");
                }
                let host = r.host.as_ref().map(|host| {
                    if host.is_empty()
                        || host.len() > 255
                        || host
                            .chars()
                            .any(|c| c.is_control() || c.is_whitespace() || c == '/')
                    {
                        self.error(&field, "invalid host");
                    }
                    host.to_ascii_lowercase()
                });
                ir::RewriteRoute {
                    request_headers: headers,
                    host,
                    strip_prefix: r
                        .strip_prefix
                        .as_ref()
                        .map(|prefix| {
                            // The rest of the path has to start with the
                            // slash that such a prefix would take away.
                            if prefix.ends_with('/') {
                                self.error(&field, "a path prefix to strip does not end with `/`");
                            }
                            self.path_prefix(prefix, &field)
                        }),
                    prepend_prefix: r
                        .prepend_prefix
                        .as_ref()
                        .map(|prefix| self.path_prefix(prefix, &field)),
                }
            }),
            transform: route.transform_response.as_ref().map(|t| {
                let field = format!("{location}.transform-response");
                let max_bytes = t.max_bytes.unwrap_or(262144);
                if max_bytes == 0 || max_bytes > (1 << 20) {
                    self.error(
                        &format!("{field}.max-bytes"),
                        "must be between 1 and 1048576",
                    );
                }
                if t.json.operations.is_empty() {
                    self.error(&format!("{field}.json"), "needs at least one operation");
                }
                if t.json.operations.len() > 16 {
                    self.error(&format!("{field}.json"), "at most 16 operations");
                }
                let operations = t
                    .json
                    .operations
                    .iter()
                    .map(|operation| match operation {
                        m::TransformOp::Remove { pointer } => ir::TransformOp::Remove {
                            pointer: self.json_pointer(pointer, &field),
                        },
                        m::TransformOp::Rename { pointer, to } => {
                            if to.is_empty()
                                || to.len() > 128
                                || to.chars().any(char::is_control)
                            {
                                self.error(&field, "a rename target is a member name of at most 128 bytes");
                            }
                            ir::TransformOp::Rename {
                                pointer: self.json_pointer(pointer, &field),
                                to: to.clone(),
                            }
                        }
                        m::TransformOp::Keep { pointers } => {
                            if pointers.is_empty() {
                                self.error(&field, "`keep` needs at least one pointer");
                            }
                            ir::TransformOp::Keep {
                                pointers: pointers
                                    .iter()
                                    .map(|pointer| self.json_pointer(pointer, &field))
                                    .collect(),
                            }
                        }
                    })
                    .collect();
                ir::TransformRoute {
                    max_bytes,
                    operations,
                }
            }),
            compress: route
                .compress_response
                .as_ref()
                .map(|c| self.compress(c, &format!("{location}.compress-response"))),
            aggregate: self.aggregate(route, &format!("{location}.aggregate-response")),
            ws: route
                .ws_message
                .as_ref()
                .map(|ws| self.ws_message(ws, &format!("{location}.ws-message"))),
            grpc: self.grpc(route, location),
            behavior: self.route_behavior(route, &format!("{location}.behavior")),
            cache: route.cache_response.as_ref().map(|c| {
                let field = format!("{location}.cache-response");
                if c.ttl == 0 || c.ttl > 3600 {
                    self.error(&format!("{field}.ttl"), "must be between 1 and 3600");
                }
                let max_bytes = c.max_bytes.unwrap_or(262144);
                if max_bytes == 0 || max_bytes > (1 << 20) {
                    self.error(
                        &format!("{field}.max-bytes"),
                        "must be between 1 and 1048576",
                    );
                }
                let token = |text: &str| {
                    !text.is_empty()
                        && text.len() <= 127
                        && text
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"!#$&-^_.+".contains(&b))
                };
                if c.content_types.is_empty() || c.content_types.len() > 8 {
                    self.error(&format!("{field}.content-type"), "needs 1 to 8 media types");
                }
                for kind in &c.content_types {
                    let whole = kind.split_once('/');
                    if !whole.is_some_and(|(a, b)| token(a) && token(b)) {
                        self.error(
                            &format!("{field}.content-type"),
                            "a media type such as application/json, without parameters",
                        );
                    }
                }
                if c.vary.len() > 8 {
                    self.error(&format!("{field}.vary"), "at most 8 headers");
                }
                for name in &c.vary {
                    if !token(name) {
                        self.error(&format!("{field}.vary"), "is not the name of a header");
                    }
                    // Different for every request, so nothing would be found again.
                    if name.eq_ignore_ascii_case("x-arkgate-trace") {
                        self.error(&format!("{field}.vary"), "the trace ID is never part of a key");
                    }
                    // A request with one of them never takes part.
                    if ["authorization", "cookie"].contains(&name.to_ascii_lowercase().as_str()) {
                        self.error(
                            &format!("{field}.vary"),
                            "a request with Authorization or Cookie is never cached",
                        );
                    }
                }
                let lower = |all: &[String]| {
                    let mut all: Vec<String> = all.iter().map(|v| v.to_ascii_lowercase()).collect();
                    all.sort();
                    all.dedup();
                    all
                };
                ir::CacheRoute {
                    ttl: c.ttl,
                    max_bytes,
                    content_types: lower(&c.content_types),
                    vary: lower(&c.vary),
                }
            }),
        };
        if compiled.aggregate.is_some() {
            // The answer of an aggregate is built here, so a step that would
            // change it after the fact is refused rather than skipped.
            let field = format!("{location}.aggregate-response");
            if compiled.transform.is_some() {
                self.error(&field, "cannot be used with `transform-response`");
            }
            if compiled
                .crs
                .as_ref()
                .is_some_and(|crs| crs.inspect_responses)
            {
                self.error(&field, "cannot be used with the inspection of responses");
            }
        }
        compiled
    }

    /// Validates the `compress-response` block of a route.
    fn compress(&mut self, c: &m::CompressResponse, field: &str) -> ir::CompressRoute {
        let mut codings: Vec<String> = Vec::new();
        for coding in &c.codings {
            let coding = coding.to_ascii_lowercase();
            if !["br", "zstd", "gzip"].contains(&coding.as_str()) {
                self.error(
                    &format!("{field}.coding"),
                    "one of \"br\", \"zstd\" or \"gzip\"",
                );
            } else if codings.contains(&coding) {
                self.error(&format!("{field}.coding"), "a coding is named once");
            } else {
                codings.push(coding);
            }
        }
        if codings.is_empty() {
            codings = ["br", "zstd", "gzip"].map(String::from).to_vec();
        }
        let level = c.level.unwrap_or(5);
        if !(1..=9).contains(&level) {
            self.error(&format!("{field}.level"), "must be between 1 and 9");
        }
        let min_bytes = c.min_bytes.unwrap_or(1024);
        if !(20..=(1 << 20)).contains(&min_bytes) {
            self.error(
                &format!("{field}.min-bytes"),
                "must be between 20 and 1048576",
            );
        }
        let max_bytes = c.max_bytes.unwrap_or(16 << 20);
        if max_bytes < min_bytes || max_bytes > (1 << 30) {
            self.error(
                &format!("{field}.max-bytes"),
                "must be at least min-bytes and at most 1073741824",
            );
        }
        let token = |text: &str| {
            !text.is_empty()
                && text.len() <= 127
                && text
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$&-^_.+".contains(&b))
        };
        if c.content_types.len() > 16 {
            self.error(&format!("{field}.content-type"), "at most 16 media types");
        }
        let mut content_types: Vec<String> = c
            .content_types
            .iter()
            .map(|kind| kind.to_ascii_lowercase())
            .collect();
        for kind in &content_types {
            let valid = match kind.split_once('/') {
                // `*/*+json`: every type with this suffix.
                Some(("*", rest)) => rest.strip_prefix("*+").is_some_and(token),
                Some((a, "*")) => token(a),
                Some((a, b)) => token(a) && token(b),
                None => false,
            };
            if !valid {
                self.error(
                    &format!("{field}.content-type"),
                    "a media type such as application/json, a pattern such as text/* or */*+json, without parameters",
                );
            }
        }
        if content_types.is_empty() {
            content_types = [
                "text/*",
                "application/json",
                "application/javascript",
                "application/xml",
                "*/*+json",
                "*/*+xml",
            ]
            .map(String::from)
            .to_vec();
        }
        content_types.sort();
        content_types.dedup();
        ir::CompressRoute {
            codings,
            level,
            min_bytes,
            max_bytes,
            content_types,
        }
    }

    /// Validates the `aggregate-response` block of a route.
    fn aggregate(&mut self, route: &m::Route, location: &str) -> Option<ir::AggregateRoute> {
        let aggregate = route.aggregate_response.as_ref()?;
        if route.cache_response.is_some() {
            self.error(location, "cannot be used with `cache-response`");
        }
        if route.rewrite.is_some() {
            self.error(location, "cannot be used with `rewrite`");
        }
        if !(2..=8).contains(&aggregate.backends.len()) {
            self.error(location, "needs 2 to 8 backends");
        }
        let timeout = self.duration(&aggregate.timeout, &format!("{location}.timeout"));
        if !(10..=30_000).contains(&timeout) {
            self.error(
                &format!("{location}.timeout"),
                "must be between 10ms and 30s",
            );
        }
        let backend_timeout = aggregate.backend_timeout.as_ref().map_or(timeout, |text| {
            self.duration(text, &format!("{location}.backend-timeout"))
        });
        if backend_timeout > timeout {
            self.error(
                &format!("{location}.backend-timeout"),
                "must not be longer than `timeout`",
            );
        }
        let max_bytes = aggregate.max_bytes.unwrap_or(262144);
        if max_bytes == 0 || max_bytes > (1 << 20) {
            self.error(
                &format!("{location}.max-bytes"),
                "must be between 1 and 1048576",
            );
        }
        let max_total_bytes = aggregate.max_total_bytes.unwrap_or(262144);
        if max_total_bytes == 0 || max_total_bytes > (1 << 20) {
            self.error(
                &format!("{location}.max-total-bytes"),
                "must be between 1 and 1048576",
            );
        }
        let mut keys = HashSet::new();
        let mut backends = Vec::new();
        for (position, backend) in aggregate.backends.iter().enumerate() {
            let at = format!("{location}.backends[{position}]");
            if backend.upstream.trim().is_empty() {
                self.error(&format!("{at}.upstream"), "upstream must not be empty");
            }
            let path = &backend.path;
            if !path.starts_with('/') || path.starts_with("//") {
                self.error(&format!("{at}.path"), "must start with one `/`");
            }
            if path.len() > 8192 {
                self.error(&format!("{at}.path"), "is at most 8192 bytes");
            }
            if !path.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
                self.error(
                    &format!("{at}.path"),
                    "has only printable ASCII characters, as a request target",
                );
            }
            if path.contains('#') {
                self.error(&format!("{at}.path"), "has no `#`");
            }
            let key = &backend.key;
            if key.is_empty() || key.len() > 128 {
                self.error(&format!("{at}.key"), "is 1 to 128 bytes");
            }
            if key.chars().any(char::is_control) {
                self.error(&format!("{at}.key"), "has no control characters");
            }
            // The marker of a partial answer lives under this name.
            if key.to_ascii_lowercase().starts_with("_arkgate") {
                self.error(&format!("{at}.key"), "`_arkgate` is reserved for the proxy");
            }
            if !keys.insert(key.clone()) {
                self.error(&format!("{at}.key"), format!("duplicate key `{key}`"));
            }
            let mut headers: Vec<String> = Vec::new();
            for header in &backend.forward_headers {
                let name = self.header_name(header, &format!("{at}.forward-headers"));
                // Some upstreams read an underscore as a dash.
                let plain = name.replace('_', "-");
                // A sub-request has no body and one end, and the proxy
                // chose both. A client header must not say otherwise.
                if forbidden_header(&plain) || plain == "expect" || plain.starts_with("proxy-") {
                    self.error(
                        &format!("{at}.forward-headers"),
                        format!("header `{name}` cannot be forwarded"),
                    );
                }
                // Every sub-request has these already. A second copy from
                // the client would stand beside the one of the proxy.
                if matches!(
                    plain.as_str(),
                    "accept" | "accept-encoding" | "accept-language" | "user-agent"
                ) || self.reserved.iter().any(|r| r.replace('_', "-") == plain)
                {
                    self.error(
                        &format!("{at}.forward-headers"),
                        format!("header `{name}` is written by the proxy"),
                    );
                }
                if headers.contains(&name) {
                    self.error(
                        &format!("{at}.forward-headers"),
                        format!("header `{name}` appears more than once"),
                    );
                }
                headers.push(name);
            }
            if headers.len() > 8 {
                self.error(&format!("{at}.forward-headers"), "at most 8 headers");
            }
            backends.push(ir::AggregateBackend {
                upstream: backend.upstream.clone(),
                path: backend.path.clone(),
                key: backend.key.clone(),
                forward_headers: headers,
            });
        }
        if aggregate
            .backends
            .first()
            .is_some_and(|first| first.upstream != route.upstream)
        {
            self.error(location, "the route `upstream` must name the first backend");
        }
        Some(ir::AggregateRoute {
            timeout_ms: timeout,
            backend_timeout_ms: backend_timeout,
            max_bytes,
            max_total_bytes,
            on_failure: match aggregate.on_failure {
                m::AggregateFailure::All => ir::AggregateFailure::All,
                m::AggregateFailure::Partial => ir::AggregateFailure::Partial,
            },
            backends,
        })
    }

    /// Validates the `ws-message` block of a route.
    fn ws_message(&mut self, ws: &m::WsMessage, location: &str) -> ir::WsRoute {
        let frame = ws.max_frame_bytes.unwrap_or(65536);
        if !(1..=65536).contains(&frame) {
            self.error(
                &format!("{location}.max-frame-bytes"),
                "must be between 1 and 65536",
            );
        }
        let message = ws.max_message_bytes.unwrap_or(256 << 10);
        if !(1..=(1 << 20)).contains(&message) {
            self.error(
                &format!("{location}.max-message-bytes"),
                "must be between 1 and 1048576",
            );
        }
        if frame > message {
            self.error(location, "a frame is at most a message");
        }
        let fragments = ws.max_fragments.unwrap_or(128);
        if !(1..=128).contains(&fragments) {
            self.error(
                &format!("{location}.max-fragments"),
                "must be between 1 and 128",
            );
        }
        let deadline = ws.deadline.as_ref().map_or(10_000, |text| {
            self.duration(text, &format!("{location}.deadline"))
        });
        if !(10..=10_000).contains(&deadline) {
            self.error(
                &format!("{location}.deadline"),
                "must be between 10ms and 10s",
            );
        }
        let rate = ws.rate.unwrap_or(100);
        if !(1..=100).contains(&rate) {
            self.error(&format!("{location}.rate"), "must be between 1 and 100");
        }
        ir::WsRoute {
            mode: match ws.mode {
                m::Mode::Enforce => Mode::Enforce,
                m::Mode::Shadow => Mode::Shadow,
            },
            max_frame_bytes: frame,
            max_message_bytes: message,
            max_fragments: fragments,
            deadline_ms: deadline,
            rate,
            on_uninspectable: match ws.on_uninspectable {
                m::WsUninspectable::Block => ir::WsUninspectable::Block,
                m::WsUninspectable::Pass => ir::WsUninspectable::Pass,
            },
        }
    }

    fn json_pointer(&mut self, value: &str, location: &str) -> String {
        if value.len() > 512 {
            self.error(location, "a JSON pointer is at most 512 bytes");
        }
        if value.chars().any(char::is_control) {
            self.error(location, "a JSON pointer has no control characters");
        }
        // The empty pointer is the whole answer, and no operation is meant
        // for that.
        if !value.starts_with('/') {
            self.error(location, "a JSON pointer starts with `/`");
        }
        for segment in value.split('/').skip(1) {
            let mut chars = segment.chars();
            while let Some(c) = chars.next() {
                match c {
                    '~' => {
                        if !matches!(chars.next(), Some('0' | '1')) {
                            self.error(location, "`~` in a JSON pointer is `~0` or `~1`");
                            break;
                        }
                    }
                    '*' if segment != "*" => {
                        self.error(location, "`*` is only a whole segment");
                        break;
                    }
                    _ => {}
                }
            }
        }
        value.to_owned()
    }

    fn crs_route(&mut self, crs: &m::Crs, location: &str) -> ir::CrsRoute {
        if crs.max_bytes == 0 {
            self.error(&format!("{location}.max-bytes"), "must be positive");
        }
        let time_location = format!("{location}.max-inspect-time");
        let inspect_ms = self.duration(&crs.max_inspect_time, &time_location);
        let levels = arkgate_engine::crs::Levels {
            detection: crs.detection_level,
            blocking: crs.blocking_level,
        };
        let range = 1..=arkgate_engine::crs::MAX_LEVEL;
        for (name, level) in [
            ("detection-level", levels.detection),
            ("blocking-level", levels.blocking),
        ] {
            if !range.contains(&level) {
                let message = format!("must be from 1 to {}", range.end());
                self.error(&format!("{location}.{name}"), message);
            }
        }
        if levels.blocking > levels.detection {
            self.error(
                &format!("{location}.blocking-level"),
                "may not exceed the detection level",
            );
        }
        self.crs_levels
            .push((format!("{location}.detection-level"), levels.detection));
        ir::CrsRoute {
            mode: mode(crs.mode),
            max_bytes: crs.max_bytes,
            max_inspect_ms: u32::try_from(inspect_ms).unwrap_or_else(|_| {
                self.error(&time_location, "duration is too large");
                0
            }),
            on_incomplete: self
                .body_failure(crs.on_incomplete, &format!("{location}.on-incomplete")),
            inspect_responses: crs.inspect_responses,
            detection_level: levels.detection,
            blocking_level: levels.blocking,
        }
    }

    /// Reads the program from an `arkgate import-crs` report, and the
    /// highest paranoia level that the report was imported at.
    fn crs_program(
        &mut self,
        relative: &str,
        location: &str,
    ) -> Option<(arkgate_engine::crs::Program, u8)> {
        let path = Path::new(relative);
        let stays_inside = path
            .components()
            .all(|part| matches!(part, Component::Normal(_) | Component::CurDir));
        if relative.is_empty() || !stays_inside {
            self.error(
                location,
                format!("path `{relative}` must be relative and stay inside the policy directory"),
            );
            return None;
        }
        let full = self.base_dir.join(path);
        let readable = std::fs::metadata(&full)
            .map_err(|error| error.to_string())
            .and_then(|meta| {
                if meta.len() > MAX_CRS_BYTES {
                    Err(format!("larger than {MAX_CRS_BYTES} bytes"))
                } else {
                    std::fs::read_to_string(&full).map_err(|error| error.to_string())
                }
            });
        let text = match readable {
            Ok(text) => text,
            Err(message) => {
                self.error(
                    location,
                    format!("cannot read CRS report `{relative}`: {message}"),
                );
                return None;
            }
        };
        let mut report = serde_json::from_str::<Value>(&text).ok();
        // A report at level 1 does not name its level.
        let imported = match report.as_ref().and_then(|r| r.get("paranoia_level")) {
            None => Some(1),
            Some(level) => level
                .as_u64()
                .and_then(|level| u8::try_from(level).ok())
                .filter(|level| (1..=arkgate_engine::crs::MAX_LEVEL).contains(level)),
        };
        let program = report
            .as_mut()
            .and_then(|report| report.get_mut("program").map(Value::take))
            .and_then(|program| {
                serde_json::from_value::<arkgate_engine::crs::Program>(program).ok()
            });
        let (Some(program), Some(imported)) = (program, imported) else {
            self.error(
                location,
                format!("`{relative}` is not a report written by `arkgate import-crs`"),
            );
            return None;
        };
        if let Err(error) = program.clone().prepare() {
            self.error(
                location,
                format!("CRS program in `{relative}` is rejected: {error}"),
            );
            return None;
        }
        Some((program, imported))
    }

    fn route_path(&mut self, path: &str, location: &str) {
        if !path.starts_with('/') {
            self.error(location, format!("path `{path}` must start with `/`"));
        }
    }

    fn body(&mut self, body: &m::Body, location: &str) -> ir::BodyPolicy {
        let content_type = body.content_type.trim().to_ascii_lowercase();
        if content_type.is_empty() || content_type.contains(';') || !content_type.contains('/') {
            self.error(
                &format!("{location}.content-type"),
                format!(
                    "invalid media type `{}`, write it without parameters",
                    body.content_type
                ),
            );
        }
        if body.max_keys == Some(0) {
            self.error(&format!("{location}.max-keys"), "must be positive");
        }
        if body.max_bytes == 0 {
            self.error(
                &format!("{location}.max-bytes"),
                "must be greater than zero",
            );
        }
        let inspect_location = format!("{location}.max-inspect-time");
        let inspect_ms = self.duration(&body.max_inspect_time, &inspect_location);
        let max_inspect_ms = u32::try_from(inspect_ms).unwrap_or_else(|_| {
            self.error(&inspect_location, "duration is too large");
            1
        });
        ir::BodyPolicy {
            content_type,
            max_bytes: body.max_bytes,
            max_keys: body.max_keys,
            max_depth: body.max_depth.unwrap_or(DEFAULT_MAX_DEPTH),
            max_inspect_ms,
            on_oversize: self.body_failure(body.on_oversize, &format!("{location}.on-oversize")),
            on_unparseable: self
                .body_failure(body.on_unparseable, &format!("{location}.on-unparseable")),
            schema: body
                .schema
                .as_ref()
                .map(|path| self.schema_file(path, &format!("{location}.schema"))),
        }
    }

    fn body_failure(&mut self, failure: m::BodyFailure, location: &str) -> ir::BodyFailure {
        match failure {
            m::BodyFailure::Pass => ir::BodyFailure::Pass,
            m::BodyFailure::Block { status } => {
                self.status(status, 400..=599, location);
                ir::BodyFailure::Block { status }
            }
        }
    }

    fn schema_file(&mut self, relative: &str, location: &str) -> ir::Schema {
        let path = Path::new(relative);
        let stays_inside = path
            .components()
            .all(|part| matches!(part, Component::Normal(_) | Component::CurDir));
        if relative.is_empty() || !stays_inside {
            self.error(
                location,
                format!(
                    "schema path `{relative}` must be relative and stay inside the policy directory"
                ),
            );
            return ir::Schema::Any;
        }
        let full = self.base_dir.join(path);
        match std::fs::metadata(&full) {
            Ok(meta) if meta.len() > MAX_SCHEMA_BYTES => {
                self.error(
                    location,
                    format!("schema file `{relative}` is larger than {MAX_SCHEMA_BYTES} bytes"),
                );
                return ir::Schema::Any;
            }
            Ok(_) => {}
            Err(error) => {
                self.error(
                    location,
                    format!("cannot read schema file `{relative}`: {error}"),
                );
                return ir::Schema::Any;
            }
        }
        let text = match std::fs::read_to_string(&full) {
            Ok(text) => text,
            Err(error) => {
                self.error(
                    location,
                    format!("cannot read schema file `{relative}`: {error}"),
                );
                return ir::Schema::Any;
            }
        };
        match serde_json::from_str::<Value>(&text) {
            Ok(value) => self.schema(&value, &format!("{location}#"), 0),
            Err(error) => {
                self.error(
                    location,
                    format!("schema file `{relative}` is not valid JSON: {error}"),
                );
                ir::Schema::Any
            }
        }
    }

    /// Converts the supported subset of JSON Schema. Unknown keywords are errors.
    fn schema(&mut self, value: &Value, location: &str, depth: usize) -> ir::Schema {
        const ANNOTATIONS: [&str; 4] = ["$schema", "$id", "title", "description"];
        if depth > MAX_SCHEMA_DEPTH {
            self.error(location, "schema is nested too deeply");
            return ir::Schema::Any;
        }
        let object = match value {
            Value::Bool(true) => return ir::Schema::Any,
            Value::Object(object) => object,
            _ => {
                self.error(location, "a schema must be an object or `true`");
                return ir::Schema::Any;
            }
        };
        let kind = match object.get("type") {
            Some(Value::String(kind)) => kind.as_str(),
            Some(_) => {
                self.error(location, "`type` must be a single string");
                return ir::Schema::Any;
            }
            None => {
                if let Some(key) = object.keys().find(|k| !ANNOTATIONS.contains(&k.as_str())) {
                    self.error(location, format!("`type` is required when `{key}` is used"));
                }
                return ir::Schema::Any;
            }
        };
        let allowed: &[&str] = match kind {
            "null" | "boolean" => &[],
            "number" | "integer" => &["minimum", "maximum"],
            "string" => &["minLength", "maxLength", "pattern", "enum"],
            "array" => &["items", "maxItems"],
            "object" => &["properties", "required", "additionalProperties"],
            other => {
                self.error(location, format!("unsupported type `{other}`"));
                return ir::Schema::Any;
            }
        };
        for key in object.keys() {
            let key = key.as_str();
            if key != "type" && !ANNOTATIONS.contains(&key) && !allowed.contains(&key) {
                self.error(
                    location,
                    format!("unsupported keyword `{key}` for type `{kind}`"),
                );
            }
        }

        let float = |c: &mut Self, key: &str| -> Option<f64> {
            let value = object.get(key)?;
            let number = value.as_f64();
            if number.is_none() {
                c.error(location, format!("`{key}` must be a number"));
            }
            number
        };
        match kind {
            "null" => ir::Schema::Null,
            "boolean" => ir::Schema::Boolean,
            "number" | "integer" => ir::Schema::Number {
                minimum: float(self, "minimum"),
                maximum: float(self, "maximum"),
                integer: kind == "integer",
            },
            "string" => {
                let length = |c: &mut Self, key: &str| -> Option<u32> {
                    let value = object.get(key)?;
                    let number = value.as_u64().and_then(|n| u32::try_from(n).ok());
                    if number.is_none() {
                        c.error(location, format!("`{key}` must be a non-negative integer"));
                    }
                    number
                };
                let min_length = length(self, "minLength");
                let max_length = length(self, "maxLength");
                let pattern = match object.get("pattern") {
                    Some(Value::String(source)) => Some(self.pattern(source, location)),
                    Some(_) => {
                        self.error(location, "`pattern` must be a string");
                        None
                    }
                    None => None,
                };
                let one_of = match object.get("enum") {
                    Some(Value::Array(items)) if !items.is_empty() => items
                        .iter()
                        .filter_map(|item| match item {
                            Value::String(text) => Some(text.clone()),
                            _ => {
                                self.error(location, "`enum` values must be strings");
                                None
                            }
                        })
                        .collect(),
                    Some(_) => {
                        self.error(location, "`enum` must be a non-empty array of strings");
                        Vec::new()
                    }
                    None => Vec::new(),
                };
                ir::Schema::String {
                    min_length,
                    max_length,
                    pattern,
                    one_of,
                }
            }
            "array" => {
                let items = match object.get("items") {
                    Some(items) => self.schema(items, &format!("{location}/items"), depth + 1),
                    None => ir::Schema::Any,
                };
                let max_items = match object.get("maxItems") {
                    Some(value) => {
                        let number = value.as_u64().and_then(|n| u32::try_from(n).ok());
                        if number.is_none() {
                            self.error(location, "`maxItems` must be a non-negative integer");
                        }
                        number
                    }
                    None => None,
                };
                ir::Schema::Array {
                    items: Box::new(items),
                    max_items,
                }
            }
            _ => {
                let properties = match object.get("properties") {
                    Some(Value::Object(properties)) => properties
                        .iter()
                        .map(|(name, schema)| {
                            let child = format!("{location}/properties/{name}");
                            (name.clone(), self.schema(schema, &child, depth + 1))
                        })
                        .collect(),
                    Some(_) => {
                        self.error(location, "`properties` must be an object");
                        Vec::new()
                    }
                    None => Vec::new(),
                };
                let required = match object.get("required") {
                    Some(Value::Array(items)) => items
                        .iter()
                        .filter_map(|item| match item {
                            Value::String(name) => Some(name.clone()),
                            _ => {
                                self.error(location, "`required` entries must be strings");
                                None
                            }
                        })
                        .collect(),
                    Some(_) => {
                        self.error(location, "`required` must be an array of strings");
                        Vec::new()
                    }
                    None => Vec::new(),
                };
                let additional_properties = match object.get("additionalProperties") {
                    Some(Value::Bool(allowed)) => *allowed,
                    Some(_) => {
                        self.error(location, "`additionalProperties` must be true or false");
                        true
                    }
                    None => true,
                };
                ir::Schema::Object {
                    properties,
                    required,
                    additional_properties,
                }
            }
        }
    }

    fn rule(&mut self, rule: &m::Rule, location: &str, access: BodyAccess) -> ir::Rule {
        let (action, reason) = self.action(&rule.action, &format!("{location}.action"));
        ir::Rule {
            id: rule.id.clone(),
            mode: mode(rule.mode),
            when: self.condition(&rule.when, &format!("{location}.when"), access),
            action,
            reason,
        }
    }

    fn needs_body(&mut self, access: BodyAccess, location: &str) {
        match access {
            BodyAccess::Available => {}
            BodyAccess::NoBodySection => self.error(
                location,
                "this refers to the JSON body, but the route has no `body` section",
            ),
            BodyAccess::NotInThisPosition => self.error(
                location,
                "the JSON body can only be used inside a route that has a `body` section",
            ),
        }
    }

    fn non_empty<T>(&mut self, values: &[T], location: &str) {
        if values.is_empty() {
            self.error(location, "at least one value is required");
        }
    }

    fn condition(
        &mut self,
        condition: &m::Condition,
        location: &str,
        access: BodyAccess,
    ) -> ir::Condition {
        use ir::Predicate as P;
        let group = |c: &mut Self, name: &str, children: &[m::Condition]| -> Vec<ir::Condition> {
            children
                .iter()
                .enumerate()
                .map(|(index, child)| {
                    c.condition(child, &format!("{location}.{name}[{index}]"), access)
                })
                .collect()
        };
        match condition {
            m::Condition::All(children) => ir::Condition::All(group(self, "all", children)),
            m::Condition::Any(children) => ir::Condition::Any(group(self, "any", children)),
            m::Condition::Not(child) => ir::Condition::Not(Box::new(self.condition(
                child,
                &format!("{location}.not"),
                access,
            ))),
            m::Condition::Ip(cidrs) => ir::Condition::Test(P::Ip {
                cidrs: self.cidrs(cidrs, &format!("{location}.ip")),
            }),
            m::Condition::Country(codes) => {
                let location = format!("{location}.country");
                self.non_empty(codes, &location);
                let codes = codes
                    .iter()
                    .map(|code| {
                        if code.len() != 2 || !code.bytes().all(|b| b.is_ascii_alphabetic()) {
                            self.error(&location, format!("invalid country code `{code}`"));
                        }
                        code.to_ascii_uppercase()
                    })
                    .collect();
                ir::Condition::Test(P::Country { codes })
            }
            m::Condition::Asn(numbers) => {
                self.non_empty(numbers, &format!("{location}.asn"));
                ir::Condition::Test(P::Asn {
                    numbers: numbers.clone(),
                })
            }
            m::Condition::Host(matcher) => ir::Condition::Test(P::Host {
                matcher: self.str_match(matcher, &format!("{location}.host")),
            }),
            m::Condition::Path(matcher) => ir::Condition::Test(P::Path {
                matcher: self.str_match(matcher, &format!("{location}.path")),
            }),
            m::Condition::Method(methods) => {
                let location = format!("{location}.method");
                self.non_empty(methods, &location);
                ir::Condition::Test(P::Method {
                    methods: self.methods(methods, &location),
                })
            }
            m::Condition::Header { name, matcher } => {
                let location = format!("{location}.header[{name}]");
                ir::Condition::Test(P::Header {
                    name: self.header_name(name, &location),
                    matcher: self.value_match(matcher, &location),
                })
            }
            m::Condition::Query { name, matcher } => {
                let location = format!("{location}.query[{name}]");
                if name.is_empty() {
                    self.error(&location, "query parameter name must not be empty");
                }
                ir::Condition::Test(P::Query {
                    name: name.clone(),
                    matcher: self.value_match(matcher, &location),
                })
            }
            m::Condition::Json { pointer, matcher } => {
                let location = format!("{location}.json[{pointer}]");
                self.needs_body(access, &location);
                self.pointer(pointer, &location);
                let text =
                    |c: &mut Self, m: m::StrMatch| ir::JsonMatch::Str(c.str_match(&m, &location));
                let matcher = match matcher {
                    m::JsonMatch::Absent => ir::JsonMatch::Absent,
                    m::JsonMatch::Present => ir::JsonMatch::Present,
                    m::JsonMatch::Gt(value) => ir::JsonMatch::Gt(*value),
                    m::JsonMatch::Lt(value) => ir::JsonMatch::Lt(*value),
                    m::JsonMatch::In(values) => {
                        self.non_empty(values, &location);
                        ir::JsonMatch::In(
                            values
                                .iter()
                                .map(|value| match value {
                                    m::Scalar::Bool(v) => ir::JsonScalar::Bool(*v),
                                    m::Scalar::Number(v) => ir::JsonScalar::Number(*v),
                                    m::Scalar::String(v) => ir::JsonScalar::String(v.clone()),
                                })
                                .collect(),
                        )
                    }
                    m::JsonMatch::Exact(v) => text(self, m::StrMatch::Exact(v.clone())),
                    m::JsonMatch::Prefix(v) => text(self, m::StrMatch::Prefix(v.clone())),
                    m::JsonMatch::Suffix(v) => text(self, m::StrMatch::Suffix(v.clone())),
                    m::JsonMatch::Contains(v) => text(self, m::StrMatch::Contains(v.clone())),
                    m::JsonMatch::Regex(v) => text(self, m::StrMatch::Regex(v.clone())),
                };
                if let ir::JsonMatch::Gt(value) | ir::JsonMatch::Lt(value) = &matcher
                    && !value.is_finite()
                {
                    self.error(&location, "the number must be finite");
                }
                ir::Condition::Test(P::Json {
                    pointer: pointer.clone(),
                    matcher,
                })
            }
            m::Condition::JsonKeyAnywhere(keys) => {
                let location = format!("{location}.json-key-anywhere");
                self.needs_body(access, &location);
                self.non_empty(keys, &location);
                ir::Condition::Test(P::JsonKeyAnywhere { keys: keys.clone() })
            }
            m::Condition::AddressList(name) => {
                let location = format!("{location}.address");
                if !arkgate_engine::lists::valid_name(name) {
                    self.error(
                        &location,
                        "a list name is 1 to 64 characters of a-z, 0-9, `.`, `_` and `-`",
                    );
                }
                ir::Condition::Test(P::AddressList { name: name.clone() })
            }
            m::Condition::Bot(name) => {
                let location = format!("{location}.bot");
                let signal = arkgate_engine::bot::Signal::parse(name).unwrap_or_else(|| {
                    self.error(
                        &location,
                        format!(
                            "unknown bot signal `{name}`, use one of {}",
                            arkgate_engine::bot::Signal::ALL.join(", ")
                        ),
                    );
                    arkgate_engine::bot::Signal::NoUserAgent
                });
                ir::Condition::Test(P::Bot { signal })
            }
            m::Condition::SsrfTarget(source) => {
                use arkgate_engine::ssrf::Source;
                let location = format!("{location}.ssrf-target");
                let source = match source {
                    m::SsrfSource::Query(name) => {
                        if name.is_empty() || name.len() > 128 {
                            self.error(&location, "a query name is 1 to 128 bytes");
                        }
                        Source::Query(name.clone())
                    }
                    m::SsrfSource::Json(pointer) => {
                        self.needs_body(access, &location);
                        self.pointer(pointer, &location);
                        Source::Json(pointer.clone())
                    }
                    m::SsrfSource::Form(name) => {
                        self.needs_body(access, &location);
                        if name.is_empty() || name.len() > 128 {
                            self.error(&location, "a form field name is 1 to 128 bytes");
                        }
                        Source::Json(format!("/{}", name.replace('~', "~0").replace('/', "~1")))
                    }
                };
                ir::Condition::Test(P::SsrfTarget { source })
            }
        }
    }

    fn str_match(&mut self, matcher: &m::StrMatch, location: &str) -> ir::StrMatch {
        match matcher {
            m::StrMatch::Exact(value) => ir::StrMatch::Exact(value.clone()),
            m::StrMatch::Prefix(value) => ir::StrMatch::Prefix(value.clone()),
            m::StrMatch::Suffix(value) => ir::StrMatch::Suffix(value.clone()),
            m::StrMatch::Contains(value) => ir::StrMatch::Contains(value.clone()),
            m::StrMatch::Regex(source) => ir::StrMatch::Regex(self.pattern(source, location)),
        }
    }

    fn value_match(&mut self, matcher: &m::ValueMatch, location: &str) -> ir::ValueMatch {
        let text = |c: &mut Self, m: m::StrMatch| ir::ValueMatch::Value(c.str_match(&m, location));
        match matcher {
            m::ValueMatch::Absent => ir::ValueMatch::Absent,
            m::ValueMatch::Present => ir::ValueMatch::Present,
            m::ValueMatch::Exact(v) => text(self, m::StrMatch::Exact(v.clone())),
            m::ValueMatch::Prefix(v) => text(self, m::StrMatch::Prefix(v.clone())),
            m::ValueMatch::Suffix(v) => text(self, m::StrMatch::Suffix(v.clone())),
            m::ValueMatch::Contains(v) => text(self, m::StrMatch::Contains(v.clone())),
            m::ValueMatch::Regex(v) => text(self, m::StrMatch::Regex(v.clone())),
        }
    }

    /// The reason code of the action at `location`.
    fn reason(&mut self, reason: &str, location: &str) -> ReasonCode {
        ReasonCode::new(reason).unwrap_or_else(|_| {
            self.error(
                &format!("{location}.reason"),
                format!(
                    "invalid reason code `{reason}`, use 1 to 64 characters of A-Z, 0-9, and _, starting with a letter"
                ),
            );
            ReasonCode::new("INVALID").expect("constant is a valid reason code")
        })
    }

    fn action(&mut self, action: &m::Action, location: &str) -> (Action, ReasonCode) {
        let reason = self.reason(&action.reason, location);
        if action.reason.starts_with(traps::REASON_PREFIX) {
            let message = format!(
                "a reason that starts with `{}` is one of the `traps` block: combined scoring reads a trap from it",
                traps::REASON_PREFIX
            );
            self.error(&format!("{location}.reason"), message);
        }
        let unused = |c: &mut Self, set: bool, name: &str, kind: &str| {
            if set {
                c.error(location, format!("`{name}` does not apply to \"{kind}\""));
            }
        };
        let compiled = match action.kind {
            m::ActionKind::Block => {
                unused(self, action.body.is_some(), "body", "block");
                unused(self, action.to.is_some(), "to", "block");
                unused(
                    self,
                    action.strip_credentials.is_some(),
                    "strip-credentials",
                    "block",
                );
                Action::Block {
                    status: self.required_status(action.status, 400..=599, location),
                }
            }
            m::ActionKind::Respond => {
                unused(self, action.to.is_some(), "to", "respond");
                unused(
                    self,
                    action.strip_credentials.is_some(),
                    "strip-credentials",
                    "respond",
                );
                let body = action.body.clone().unwrap_or_else(|| {
                    self.error(location, "\"respond\" needs a `body`");
                    String::new()
                });
                Action::Respond {
                    status: self.required_status(action.status, 200..=599, location),
                    body,
                    content_type: None,
                }
            }
            m::ActionKind::Divert => {
                unused(self, action.status.is_some(), "status", "divert");
                unused(self, action.body.is_some(), "body", "divert");
                let upstream = match &action.to {
                    Some(to) if !to.trim().is_empty() => to.clone(),
                    _ => {
                        self.error(location, "\"divert\" needs `to`");
                        String::new()
                    }
                };
                Action::Divert {
                    upstream,
                    strip_credentials: action.strip_credentials.unwrap_or(true),
                }
            }
        };
        (compiled, reason)
    }

    fn required_status(
        &mut self,
        status: Option<u16>,
        range: std::ops::RangeInclusive<u16>,
        location: &str,
    ) -> u16 {
        match status {
            Some(status) => {
                self.status(status, range, location);
                status
            }
            None => {
                self.error(location, "a `status` is required");
                *range.start()
            }
        }
    }

    fn rate_limit(
        &mut self,
        limit: &m::RateLimit,
        location: &str,
        access: BodyAccess,
    ) -> ir::RateLimit {
        let key_location = format!("{location}.key");
        if limit.key.is_empty() {
            self.error(&key_location, "at least one key part is required");
        }
        let key = limit
            .key
            .iter()
            .map(|part| match part {
                m::KeyPart::ClientIp => ir::KeyPart::ClientIp,
                m::KeyPart::ClientPrefix { v4, v6 } => {
                    if *v4 > 32 || *v6 > 128 {
                        self.error(&key_location, "prefix length is out of range");
                    }
                    ir::KeyPart::ClientPrefix { v4: *v4, v6: *v6 }
                }
                m::KeyPart::Host => ir::KeyPart::Host,
                m::KeyPart::Method => ir::KeyPart::Method,
                m::KeyPart::JwtSubject => ir::KeyPart::JwtSubject,
                m::KeyPart::Header(name) => ir::KeyPart::Header {
                    name: self.header_name(name, &key_location),
                },
                m::KeyPart::Json {
                    pointer,
                    lowercase,
                    hash,
                } => {
                    self.needs_body(access, &key_location);
                    self.pointer(pointer, &key_location);
                    ir::KeyPart::Json {
                        pointer: pointer.clone(),
                        lowercase: *lowercase,
                        hash: *hash,
                    }
                }
            })
            .collect();
        if limit.limit == 0 {
            self.error(&format!("{location}.limit"), "must be greater than zero");
        }
        let (action, reason) = self.action(&limit.action, &format!("{location}.action"));
        let when = limit
            .when
            .as_ref()
            .map(|when| self.condition(when, &format!("{location}.when"), access));
        ir::RateLimit {
            id: limit.id.clone(),
            mode: mode(limit.mode),
            when,
            key,
            limit: limit.limit,
            per_ms: self.duration(&limit.per, &format!("{location}.per")),
            burst: limit.burst,
            scope: match limit.scope {
                m::LimitScope::Local => ir::LimitScope::Local,
                m::LimitScope::Global => ir::LimitScope::Global,
            },
            on_store_error: match limit.on_store_error {
                m::StoreErrorPolicy::Local => ir::StoreErrorPolicy::Local,
                m::StoreErrorPolicy::LocalFull => ir::StoreErrorPolicy::LocalFull,
            },
            action,
            reason,
        }
    }
}

fn mode(mode: m::Mode) -> Mode {
    match mode {
        m::Mode::Enforce => Mode::Enforce,
        m::Mode::Shadow => Mode::Shadow,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations() {
        assert_eq!(parse_duration_ms("5ms"), Ok(5));
        assert_eq!(parse_duration_ms("30s"), Ok(30_000));
        assert_eq!(parse_duration_ms("1m"), Ok(60_000));
        assert_eq!(parse_duration_ms("2h"), Ok(7_200_000));
        for bad in [
            "",
            "5",
            "ms",
            "5 ms",
            "1.5s",
            "-1s",
            "5d",
            "0s",
            "99999999999999999999s",
            "18446744073709551615h",
        ] {
            assert!(parse_duration_ms(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn expiry_is_the_end_of_the_day_in_utc() {
        assert_eq!(parse_expiry("1970-01-01"), Ok(86_400));
        assert_eq!(parse_expiry("2000-02-29"), Ok(951_868_800));
        assert_eq!(parse_expiry("2027-01-31"), Ok(1_801_440_000));
        for bad in [
            "",
            "2027-1-31",
            "2027-13-01",
            "2027-02-29",
            "2027-00-10",
            "2027-04-31",
            "1969-12-31",
            "2027/01/31",
            "20270131",
            "abcd-ef-gh",
        ] {
            assert!(parse_expiry(bad).is_err(), "{bad}");
        }
    }
}
