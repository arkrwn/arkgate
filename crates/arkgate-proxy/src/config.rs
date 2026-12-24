//! Startup-only settings. Policy files have a separate reload lifecycle.
use crate::{
    ListenerMode,
    snapshot::Result,
    upstream::{model, split},
};
use arkgate_config::Format;
use arkgate_engine::{Action, CompiledPolicy, ir::ClientIpSource};
use arkgate_state::address;
use serde::{Deserialize, Serialize};
use std::{
    collections::HashSet,
    fs,
    net::SocketAddr,
    path::{Path, PathBuf},
};

/// An upstream that came with a snapshot.
pub type Added = arkgate_state::Upstream;

/// An aggregate route that reserves more than `aggregate-memory` holds, so
/// that no request of it could ever be served. Its words are the name of
/// the route, written so that no character of it leaves the line, and two
/// numbers. Unlike other reasons it has nothing else of the policy in it,
/// and so it is shown to the operator.
#[derive(Debug, PartialEq, Eq)]
pub struct OverBudget {
    route: String,
    needed: u32,
    budget: u32,
}

impl std::fmt::Display for OverBudget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the aggregate route {:?} reserves {} KiB and aggregate-memory is {} KiB",
            self.route, self.needed, self.budget
        )
    }
}

impl std::error::Error for OverBudget {}

/// A file that asks for a part of pools or splits that this release reads
/// and does not serve. Its words are fixed ones and the name of a pool or a
/// split, which the file has checked, so unlike other reasons of a start it
/// has nothing else of the file in it and is shown to the operator.
#[derive(Debug, PartialEq, Eq)]
pub struct Unserved(String);

impl Unserved {
    pub(crate) fn new(reason: String) -> Self {
        Self(reason)
    }
}

impl std::fmt::Display for Unserved {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Unserved {}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub geo: Option<crate::geo::Files>,
    #[serde(default)]
    pub jwt: Vec<crate::auth::Issuer>,
    /// The policy file, when files are the source of truth.
    #[serde(default)]
    pub policy: Option<PathBuf>,
    /// The snapshots of an admin role, when that is the source of truth.
    #[serde(default)]
    pub managed: Option<Managed>,
    pub state: PathBuf,
    /// Metrics and recent events, without authentication. A loopback address,
    /// or a private one for an admin role on another host or container.
    pub metrics: SocketAddr,
    /// Accept an unspecified metrics address. Meant for a pod, whose address
    /// is not known in advance and whose port a network policy protects.
    #[serde(default)]
    pub any_metrics_address: bool,
    /// Include request details in the audit log.
    #[serde(default = "yes")]
    pub log_details: bool,
    #[serde(default)]
    pub log_headers: Vec<String>,
    pub store: Option<SocketAddr>,
    pub replicas: Option<u32>,
    /// Mebibytes for all entries of the response cache together.
    #[serde(default, rename = "cache-memory")]
    pub cache_memory: Option<u32>,
    /// Mebibytes held for aggregate answers at one time.
    #[serde(default, rename = "aggregate-memory")]
    pub aggregate_memory: Option<u32>,
    /// Cells of the behavior table. Used when the policy has the block.
    #[serde(default, rename = "behavior-cells")]
    pub behavior_cells: Option<u32>,
    /// Worker threads of each listener. The default is one per available CPU.
    #[serde(default)]
    pub threads: Option<u32>,
    pub listeners: Vec<Listener>,
    pub upstreams: Vec<Upstream>,
    /// The networks that an upstream of a snapshot may be in. Without one,
    /// a snapshot with upstreams is refused.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub upstream_networks: Vec<ipnet::IpNet>,
    /// Upstreams with several endpoints, see ADR 0052. Left out of the
    /// written form when there is none, so a file of before is written as
    /// before.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pools: Vec<model::Pool>,
    /// Names that stand for several upstreams with weights, see ADR 0052.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub splits: Vec<split::Split>,
    /// File with the key that splits assign clients with.
    #[serde(default, rename = "split-key", skip_serializing_if = "Option::is_none")]
    pub split_key: Option<PathBuf>,
}

fn yes() -> bool {
    true
}

/// Where a proxy finds the snapshots that an admin role publishes.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Managed {
    /// Directory that the admin role publishes into, on the same host.
    #[serde(default)]
    pub store: Option<PathBuf>,
    /// The public key that snapshots are verified with.
    pub key: PathBuf,
    /// Address of an admin role on another host, as `https://host:port`.
    #[serde(default)]
    pub url: Option<String>,
    /// The authority that signed the certificate of that admin role.
    #[serde(default)]
    pub ca: Option<PathBuf>,
    /// File with the token that the admin role expects.
    #[serde(default)]
    pub token: Option<PathBuf>,
}

impl Managed {
    fn is_complete(&self) -> bool {
        let named = |p: &Option<PathBuf>| p.as_ref().is_some_and(|p| !p.as_os_str().is_empty());
        let source = match &self.url {
            None => named(&self.store) && self.ca.is_none() && self.token.is_none(),
            Some(url) => {
                let valid = arkgate_state::remote::address(url).is_ok();
                valid && self.store.is_none() && named(&self.ca) && named(&self.token)
            }
        };
        source && !self.key.as_os_str().is_empty()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct Listener {
    pub bind: SocketAddr,
    pub mode: ListenerMode,
    pub fixed: Option<String>,
    pub cert: Option<String>,
    pub key: Option<String>,
    pub ca: Option<String>,
    /// Offer HTTP/2 and HTTP/1.1 through ALPN. Experimental and off by default.
    #[serde(default)]
    pub http2: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http2_max_streams: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http2_max_resets: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http2_max_header_bytes: Option<u32>,
    /// Seconds while no HTTP/2 stream is active.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http2_idle_timeout: Option<u32>,
    /// Seconds until a whole request head must be complete. 1 to 60.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_timeout: Option<u32>,
    /// Most connections served at the same time. Zero is no limit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_connections: Option<u32>,
}

impl Listener {
    pub fn http2_max_streams(&self) -> u32 {
        self.http2_max_streams.unwrap_or(100)
    }

    pub fn http2_max_resets(&self) -> u32 {
        self.http2_max_resets.unwrap_or(20)
    }

    pub fn http2_max_header_bytes(&self) -> u32 {
        self.http2_max_header_bytes.unwrap_or(65536)
    }

    pub fn http2_idle_timeout(&self) -> u32 {
        self.http2_idle_timeout.unwrap_or(60)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Upstream {
    pub name: String,
    pub address: SocketAddr,
    #[serde(default)]
    pub honeypot: bool,
    /// TLS to this upstream. Without it the connection is plain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<UpstreamTls>,
}

/// TLS to an upstream, see ADR 0053. There is no field that turns the
/// verification of the certificate or of its name off.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct UpstreamTls {
    /// The name that is verified and sent as SNI.
    pub server_name: String,
    /// PEM file with the authorities that are trusted in place of the
    /// system roots.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca: Option<PathBuf>,
}

/// Where an allowed request goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Target {
    pub address: SocketAddr,
    /// The upstream of the process file whose `tls` block holds for this
    /// connection, as its place in the file.
    pub tls: Option<usize>,
}

/// Whether a name can be verified as a DNS name and sent as SNI.
pub(crate) fn server_name(name: &str) -> bool {
    let label = |l: &str| {
        (1..=63).contains(&l.len())
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    };
    // A last label of digits only is how an IPv4 address ends.
    let numeric = |l: &str| l.bytes().all(|b| b.is_ascii_digit());
    (1..=253).contains(&name.len())
        && name.split('.').all(label)
        && !name.rsplit('.').next().is_some_and(numeric)
}

/// The `tls` block of an upstream: `server-name "name"` and `ca "file"`.
fn kdl_tls(upstream: &kdl::KdlNode) -> Result<Option<serde_json::Value>> {
    let Some(children) = upstream.children() else {
        return Ok(None);
    };
    let [tls] = children.nodes() else {
        return Err("an upstream has at most one tls block".into());
    };
    tls_block(tls).map(Some)
}

/// One `tls` block, of a single upstream or of a pool.
pub(crate) fn tls_block(tls: &kdl::KdlNode) -> Result<serde_json::Value> {
    let plain = |n: &kdl::KdlNode| n.ty().is_none() && n.entries().is_empty();
    let Some(settings) = tls.children().filter(|_| tls.name().value() == "tls") else {
        return Err("an upstream can only have a tls block".into());
    };
    if !plain(tls) {
        return Err("tls takes its settings in a block".into());
    }
    let mut fields = serde_json::Map::new();
    for node in settings.nodes() {
        let name = node.name().value();
        let value = match node.entries() {
            [entry] if entry.name().is_none() && entry.ty().is_none() => entry.value(),
            _ => return Err("a tls setting takes one value".into()),
        };
        let kdl::KdlValue::String(value) = value else {
            return Err("a tls setting takes a string".into());
        };
        if node.ty().is_some()
            || node.children().is_some()
            || !matches!(name, "server-name" | "ca")
            || fields.insert(name.into(), value.clone().into()).is_some()
        {
            return Err("tls takes server-name and ca, each once".into());
        }
    }
    Ok(fields.into())
}

/// Makes the TLS settings of an upstream or a pool ready for use, or says
/// why they cannot be verified.
pub(crate) fn check_tls(tls: &mut UpstreamTls) -> Result<()> {
    tls.server_name.make_ascii_lowercase();
    if !server_name(&tls.server_name) {
        return Err("the server-name of an upstream must be a DNS name".into());
    }
    if tls.ca.as_ref().is_some_and(|ca| ca.as_os_str().is_empty()) {
        return Err("the ca of an upstream needs a file".into());
    }
    Ok(())
}

fn kdl_config(text: &str) -> Result<Config> {
    use serde_json::{Map, Value};
    let mut object = Map::new();
    let mut log_headers = Vec::new();
    let mut jwt = Vec::new();
    let mut listeners = Vec::new();
    let mut upstreams = Vec::new();
    let mut pools = Vec::new();
    let mut splits = Vec::new();
    let mut networks = Vec::new();
    for node in kdl::KdlDocument::parse_v2(text)?.nodes() {
        let name = node.name().value();
        let block = matches!(name, "upstream" | "split");
        if node.ty().is_some() || (node.children().is_some() && !block) {
            return Err("unexpected node type or children".into());
        }
        if name == "split" {
            splits.push(split::kdl_split(node)?);
            continue;
        }
        // An upstream with a block and no address of its own is a pool.
        let single = |e: &kdl::KdlEntry| e.name().is_some_and(|n| n.value() == "address");
        if name == "upstream" && node.children().is_some() && !node.entries().iter().any(single) {
            pools.push(model::kdl_pool(node)?);
            continue;
        }
        let mut fields = Map::new();
        if let Some(tls) = kdl_tls(node)? {
            fields.insert("tls".into(), tls);
        }
        for entry in node.entries() {
            if entry.ty().is_some() {
                return Err("unexpected annotation".into());
            }
            let key = entry.name().map_or("", |v| v.value());
            let value = match entry.value() {
                kdl::KdlValue::String(s) => Value::String(s.clone()),
                kdl::KdlValue::Integer(i)
                    if matches!(
                        name,
                        "replicas"
                            | "threads"
                            | "cache-memory"
                            | "aggregate-memory"
                            | "behavior-cells"
                    ) || (name == "listener"
                        && (key.starts_with("http2-")
                            || matches!(key, "head-timeout" | "max-connections")))
                        || (matches!(name, "jwt" | "geo") && key == "max_age") =>
                {
                    Value::from(u32::try_from(*i)?)
                }
                kdl::KdlValue::Bool(b) => Value::Bool(*b),
                _ => return Err("expected string or boolean".into()),
            };
            if fields.insert(key.to_string(), value).is_some() {
                return Err("repeated property".into());
            }
        }
        match name {
            "geo" | "managed" if !object.contains_key(name) => {
                object.insert(name.into(), Value::Object(fields));
            }
            "log_header" if fields.len() == 1 => {
                log_headers.push(fields.remove("").ok_or("expected log_header name")?);
            }
            "jwt" => jwt.push(Value::Object(fields)),
            "listener" => listeners.push(Value::Object(fields)),
            "upstream" => upstreams.push(Value::Object(fields)),
            "upstream_network" if fields.len() == 1 => {
                networks.push(fields.remove("").ok_or("expected a network")?);
            }
            "replicas" | "threads" | "cache-memory" | "aggregate-memory" | "behavior-cells"
                if node.entries().len() == 1 && node.entries()[0].name().is_none() =>
            {
                if object
                    .insert(name.into(), fields.remove("").ok_or("expected a count")?)
                    .is_some()
                {
                    return Err("repeated replicas or threads".into());
                }
            }
            "store"
            | "metrics"
            | "any_metrics_address"
            | "log_details"
            | "state"
            | "policy"
            | "split-key"
                if fields.len() == 1 =>
            {
                let value = fields.remove("").ok_or("expected positional argument")?;
                if object.insert(name.to_owned(), value).is_some() {
                    return Err("repeated setting".into());
                }
            }
            _ => return Err("invalid process configuration".into()),
        }
    }
    object.insert("log_headers".into(), Value::Array(log_headers));
    object.insert("jwt".into(), Value::Array(jwt));
    object.insert("listeners".into(), Value::Array(listeners));
    object.insert("upstreams".into(), Value::Array(upstreams));
    object.insert("upstream_networks".into(), Value::Array(networks));
    if !pools.is_empty() {
        object.insert("pools".into(), Value::Array(pools));
    }
    if !splits.is_empty() {
        object.insert("splits".into(), Value::Array(splits));
    }
    Ok(serde_json::from_value(Value::Object(object))?)
}

impl Upstream {
    fn place(&self) -> (SocketAddr, Option<&str>, bool) {
        let name = self.tls.as_ref().map(|tls| tls.server_name.as_str());
        (self.address, name, self.honeypot)
    }
}

/// Adds the addresses of upstreams to those that are taken. No two share
/// one, except upstreams with TLS whose server names differ and that are
/// of one kind: one TLS endpoint can serve several names, but a honeypot
/// is never at the address of an application. An IPv4 address that is
/// written as IPv6 is the same address.
fn distinct<'a>(
    mut taken: HashSet<SocketAddr>,
    places: impl Iterator<Item = (SocketAddr, Option<&'a str>, bool)>,
) -> Option<HashSet<SocketAddr>> {
    let mut names: std::collections::HashMap<SocketAddr, Vec<(&str, bool)>> = Default::default();
    for (address, name, honeypot) in places {
        let address = one(address);
        let known = names.entry(address).or_default();
        let free = match name {
            Some(name) if !known.is_empty() => {
                known.iter().all(|(n, h)| *n != name && *h == honeypot)
            }
            _ => taken.insert(address),
        };
        if !free {
            return None;
        }
        known.extend(name.map(|name| (name, honeypot)));
    }
    Some(taken)
}

/// A socket in the one way that it is compared.
pub(crate) fn one(address: SocketAddr) -> SocketAddr {
    SocketAddr::new(address.ip().to_canonical(), address.port())
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let text = fs::read_to_string(path)?;
        let format = Format::from_extension(
            path.extension()
                .and_then(|v| v.to_str())
                .ok_or("missing extension")?,
        )?;
        let mut config = Self::parse(format, &text)?;
        let base = path.parent().ok_or("missing base directory")?;
        if let Some(g) = &mut config.geo {
            for file in [&mut g.country, &mut g.asn].into_iter().flatten() {
                *file = base.join(&*file);
            }
        }
        for i in &mut config.jwt {
            i.jwks = base.join(&i.jwks);
        }
        config.policy = config.policy.map(|p| base.join(p));
        if let Some(m) = &mut config.managed {
            m.key = base.join(&m.key);
            for path in [&mut m.store, &mut m.ca, &mut m.token]
                .into_iter()
                .flatten()
            {
                *path = base.join(&*path);
            }
        }
        config.state = base.join(config.state);
        for l in &mut config.listeners {
            for path in [&mut l.cert, &mut l.key, &mut l.ca].into_iter().flatten() {
                *path = base.join(&*path).to_str().ok_or("invalid TLS path")?.into();
            }
        }
        let single = config.upstreams.iter_mut().map(|u| &mut u.tls);
        let pooled = config.pools.iter_mut().map(|p| &mut p.tls);
        for tls in single.chain(pooled).flatten() {
            tls.ca = tls.ca.take().map(|ca| base.join(ca));
        }
        config.split_key = config.split_key.map(|key| base.join(key));
        if let Some(key) = &config.split_key {
            split::key_file(key)?;
        }
        Ok(config)
    }

    pub fn parse(format: Format, text: &str) -> Result<Self> {
        let mut cfg: Self = match format {
            Format::Kdl => kdl_config(text)?,
            Format::Json => serde_json::from_str(text)?,
            Format::Toml => toml::from_str(text)?,
        };
        if !cfg.log_details && !cfg.log_headers.is_empty() {
            return Err("log_header requires log_details to be enabled".into());
        }
        if cfg.log_headers.len() > 8 {
            return Err("at most 8 log_header names are allowed".into());
        }
        let mut seen = HashSet::new();
        for name in &mut cfg.log_headers {
            http::HeaderName::from_bytes(name.as_bytes()).map_err(|_| "invalid log_header name")?;
            name.make_ascii_lowercase();
            if matches!(
                name.as_str(),
                "authorization" | "proxy-authorization" | "cookie" | "set-cookie" | "x-api-key"
            ) || ["token", "secret", "password", "session"]
                .iter()
                .any(|part| name.contains(part))
            {
                return Err(format!("log_header cannot record sensitive header {name}").into());
            }
            if !seen.insert(name.as_str()) {
                return Err(format!("duplicate log_header {name}").into());
            }
        }
        if cfg.cache_memory.is_some_and(|m| !(1..=4096).contains(&m)) {
            return Err("cache-memory is 1 to 4096 mebibytes".into());
        }
        if cfg
            .aggregate_memory
            .is_some_and(|m| !(1..=4096).contains(&m))
        {
            return Err("aggregate-memory is 1 to 4096 mebibytes".into());
        }
        if cfg.threads == Some(0) {
            return Err("threads must be positive".into());
        }
        if cfg.replicas == Some(0)
            || cfg
                .store
                .is_some_and(|s| s.port() == 0 || !address::internal(s.ip()))
        {
            return Err("invalid private store or replica count".into());
        }
        if cfg.listeners.is_empty()
            || (cfg.upstreams.is_empty() && cfg.pools.is_empty())
            || !(address::internal(cfg.metrics.ip())
                || (cfg.any_metrics_address && cfg.metrics.ip().is_unspecified()))
            || cfg.metrics.port() == 0
            || cfg.state.as_os_str().is_empty()
            || cfg
                .policy
                .as_ref()
                .is_some_and(|p| p.as_os_str().is_empty())
        {
            return Err(
                "missing listeners, upstreams, file settings or internal metrics address".into(),
            );
        }
        if cfg.policy.is_some() == cfg.managed.is_some() {
            return Err("exactly one of policy and managed is required".into());
        }
        if cfg.managed.as_ref().is_some_and(|m| !m.is_complete()) {
            return Err("managed requires a key, and either a store or url, ca and token".into());
        }
        let mut routes = HashSet::new();
        for i in &cfg.jwt {
            if !routes.insert(&i.route)
                || i.route.trim().is_empty()
                || i.issuer.trim().is_empty()
                || i.audience.trim().is_empty()
                || i.jwks.as_os_str().is_empty()
                || i.max_age == 0
            {
                return Err("invalid or duplicate jwt route".into());
            }
        }
        let mut names = HashSet::new();
        for u in &mut cfg.upstreams {
            if u.name.trim().is_empty()
                || !names.insert(&u.name)
                || u.address.port() == 0
                || u.address.ip().is_unspecified()
            {
                return Err("invalid or repeated upstream".into());
            }
            if let Some(tls) = &mut u.tls {
                check_tls(tls)?;
            }
        }
        model::check(&mut cfg)?;
        split::check(&cfg)?;
        let pooled = cfg.pools.iter().flat_map(model::Pool::places);
        let places = cfg.upstreams.iter().map(Upstream::place).chain(pooled);
        let Some(mut addresses) = distinct(HashSet::from([one(cfg.metrics)]), places) else {
            return Err("invalid or repeated upstream".into());
        };
        if cfg.upstream_networks.len() > 64 {
            return Err("at most 64 upstream networks".into());
        }
        for l in &cfg.listeners {
            if !addresses.insert(one(l.bind)) || l.bind.port() == 0 {
                return Err("invalid listener address".into());
            }
            let tls = l.cert.is_some();
            let h2_limits = [
                l.http2_max_streams,
                l.http2_max_resets,
                l.http2_max_header_bytes,
                l.http2_idle_timeout,
            ]
            .into_iter()
            .any(|value| value.is_some());
            if l.http2 && !tls {
                return Err("HTTP/2 requires a TLS listener".into());
            }
            if !l.http2 && h2_limits {
                return Err("HTTP/2 limits require http2=#true".into());
            }
            if l.http2
                && (!(1..=1000).contains(&l.http2_max_streams())
                    || !(1..=1000).contains(&l.http2_max_resets())
                    || !(1024..=1048576).contains(&l.http2_max_header_bytes())
                    || !(1..=3600).contains(&l.http2_idle_timeout()))
            {
                return Err("invalid HTTP/2 limit".into());
            }
            if tls != l.key.is_some()
                || (!tls && l.ca.is_some())
                || (!address::internal(l.bind.ip()) && l.ca.is_none())
            {
                return Err(
                    "public listeners require mutual TLS, TLS requires certificate and key".into(),
                );
            }
            if (l.mode == ListenerMode::Waf) != l.fixed.is_some()
                || l.fixed.as_ref().is_some_and(|n| !cfg.application(n))
            {
                return Err("only waf listeners require a fixed application upstream".into());
            }
            if !(1..=60).contains(&l.head_timeout.unwrap_or(10)) {
                return Err("head-timeout is 1 to 60 seconds".into());
            }
        }
        Ok(cfg)
    }

    pub fn peer(&self, name: &str, honeypot: bool) -> Option<Target> {
        let found = |u: &Upstream| u.name == name && u.honeypot == honeypot;
        if let Some((index, upstream)) = self.upstreams.iter().enumerate().find(|(_, u)| found(u)) {
            return Some(Target {
                address: upstream.address,
                tls: upstream.tls.as_ref().map(|_| index),
            });
        }
        // A pool is never a honeypot. Its first endpoint stands for the pool
        // here, and `Trust::resolve` chooses the one of each request.
        let pooled = |(_, p): &(usize, &model::Pool)| !honeypot && p.name == name;
        let (index, pool) = self.pools.iter().enumerate().find(pooled)?;
        Some(Target {
            address: pool.endpoints.first()?.address,
            tls: pool.tls.as_ref().map(|_| self.upstreams.len() + index),
        })
    }

    /// The name and the TLS settings of every upstream and then of every
    /// pool, which is the order that the `tls` of a `Target` counts in.
    pub fn trust(&self) -> impl Iterator<Item = (&str, Option<&UpstreamTls>)> {
        let single = self
            .upstreams
            .iter()
            .map(|u| (u.name.as_str(), u.tls.as_ref()));
        let pooled = self.pools.iter().map(|p| (p.name.as_str(), p.tls.as_ref()));
        single.chain(pooled)
    }

    /// What this file asks for that this release reads and does not do yet,
    /// see the plan of ADR 0052. A proxy does not start with such a file,
    /// so that nobody runs with a part that is believed to work.
    pub fn unserved(&self) -> Option<String> {
        let later = "which this release reads and does not act on yet";
        if let Some(split) = self.splits.first() {
            return Some(format!("the file has the split {}, {later}", split.name));
        }
        // A pool reads the key for the names of its endpoints. Without a
        // pool the key has no use.
        if self.split_key.is_some() && self.pools.is_empty() {
            return Some("the file has a split-key and no split".to_owned());
        }
        let (name, part) = self
            .pools
            .iter()
            .find_map(|p| p.unserved().map(|part| (&p.name, part)))?;
        Some(format!("the pool {name} has {part}, {later}"))
    }

    /// Whether a name is an application of this file: a single upstream
    /// that is no honeypot, a pool or a split.
    fn application(&self, name: &str) -> bool {
        self.peer(name, false).is_some()
            || self.pools.iter().any(|p| p.name == name)
            || self.splits.iter().any(|s| s.name == name)
    }

    /// The address of an upstream, with those of the snapshot before those
    /// of the file.
    ///
    /// An upstream of a snapshot is plain. `check_upstreams` refuses one that
    /// would take the place of an upstream with `tls`.
    pub fn peer_with(&self, added: &[Added], name: &str, honeypot: bool) -> Option<Target> {
        let found = added
            .iter()
            .find(|u| u.name == name && u.honeypot == honeypot);
        let plain = |u: &Added| Target {
            address: u.address,
            tls: None,
        };
        found.map(plain).or_else(|| self.peer(name, honeypot))
    }

    /// The sockets that this proxy listens on or depends on, which are never
    /// an upstream: its listeners, its metrics, the shared store and the
    /// admin role when the file names it by address.
    pub(crate) fn used(&self) -> Vec<SocketAddr> {
        let binds = self.listeners.iter().map(|l| l.bind);
        let mut used: Vec<SocketAddr> = binds.chain([self.metrics]).chain(self.store).collect();
        if let Some(url) = self.managed.as_ref().and_then(|m| m.url.as_deref())
            && let Ok((host, port)) = arkgate_state::remote::address(url)
            && let Ok(ip) = host.parse()
        {
            used.push(SocketAddr::new(ip, port));
        }
        used
    }

    /// Whether this host lets the upstreams of a snapshot be used. The host
    /// decides where traffic may go, see ADR 0037. The rule
    /// for one address is `arkgate_state::address::upstream`, which the admin
    /// role asks too.
    pub fn check_upstreams(&self, added: &[Added]) -> Result<()> {
        if added.is_empty() {
            return Ok(());
        }
        if self.upstream_networks.is_empty() {
            return Err("the snapshot carries upstreams and this proxy allows no network".into());
        }
        let used = self.used();
        for upstream in added {
            if upstream.address.port() == 0 {
                return Err(format!("the upstream {} needs a port", upstream.name).into());
            }
            address::upstream(upstream.address, &self.upstream_networks, &used)
                .map_err(|refusal| refusal.explain(&upstream.name))?;
        }
        // A snapshot has no TLS settings, so its upstreams are plain. One
        // that took the name of an upstream with `tls`, or a name that reads
        // like it, or any port of its host, would have requests for that
        // host leave in plain. See ADR 0053.
        let like = |a: &str, b: &str| a.trim().eq_ignore_ascii_case(b.trim());
        for u in self.upstreams.iter().filter(|u| u.tls.is_some()) {
            let host = u.address.ip().to_canonical();
            let near = |a: &&Added| a.address.ip().to_canonical() == host || like(&a.name, &u.name);
            if added.iter().any(|a| near(&a)) {
                return Err(format!("the upstream {} has tls in the process file", u.name).into());
            }
        }
        // A pool stays what the file says. A snapshot has single upstreams
        // only, and one with the name of a pool would put one plain address
        // in its place. With `tls` the rule above holds for a pool too.
        for pool in &self.pools {
            let hosts = || pool.endpoints.iter().map(|e| e.address.ip().to_canonical());
            let near = |a: &Added| {
                let host = a.address.ip().to_canonical();
                like(&a.name, &pool.name) || hosts().any(|h| h == host)
            };
            let taken = |a: &Added| a.name == pool.name || (pool.tls.is_some() && near(a));
            if added.iter().any(taken) {
                return Err(
                    format!("the upstream {} is a pool of the process file", pool.name).into(),
                );
            }
        }
        if let Some(split) = self
            .splits
            .iter()
            .find(|s| added.iter().any(|a| a.name == s.name))
        {
            let text = "is a split of the process file";
            return Err(format!("the upstream {} {text}", split.name).into());
        }
        // As in the file, no two upstreams share an address, so that a
        // honeypot is never the application. The exception for TLS needs
        // server names, which a snapshot does not have.
        let kept = self.upstreams.iter().filter(|u| {
            !added
                .iter()
                .any(|a| a.name == u.name && a.honeypot == u.honeypot)
        });
        let places = kept
            .map(Upstream::place)
            .chain(self.pools.iter().flat_map(model::Pool::places))
            .chain(added.iter().map(|u| (u.address, None, u.honeypot)));
        if distinct(HashSet::new(), places).is_none() {
            return Err("two upstreams share an address".into());
        }
        Ok(())
    }

    /// The kibibytes that all fan outs together may hold.
    pub fn aggregate_budget(&self) -> u32 {
        self.aggregate_memory.unwrap_or(64) * 1024
    }

    pub fn check_policy(&self, p: &CompiledPolicy, added: &[Added]) -> Result<()> {
        self.check_upstreams(added)?;
        if self
            .jwt
            .iter()
            .any(|i| !p.routes.iter().any(|r| r.id == i.route))
        {
            return Err("unknown jwt route".into());
        }
        let gateway = self.listeners.iter().any(|l| l.mode != ListenerMode::Waf);
        let known =
            |name: &str| self.peer_with(added, name, false).is_some() || self.application(name);
        if gateway && p.routes.iter().any(|r| !known(&r.upstream)) {
            return Err("unknown route upstream".into());
        }
        for route in &p.routes {
            let Some(aggregate) = &route.aggregate else {
                continue;
            };
            // A waf listener has no gateway features.
            if !gateway {
                return Err("an aggregate route needs a gateway listener".into());
            }
            for backend in &aggregate.backends {
                // The decoy is never a backend.
                if self.peer_with(added, &backend.upstream, true).is_some() {
                    return Err("an aggregate backend is not a honeypot".into());
                }
                if !known(&backend.upstream) {
                    return Err("unknown aggregate backend".into());
                }
            }
            // A route that can never get its reservation would answer 503
            // to every request. It is refused where the operator sees it.
            let (needed, budget) = (
                crate::aggregate::reserve(aggregate),
                self.aggregate_budget(),
            );
            if needed > budget {
                return Err(OverBudget {
                    route: route.id.clone(),
                    needed,
                    budget,
                }
                .into());
            }
        }
        if p.routes.iter().any(|r| r.ws.is_some()) {
            // ADR 0050 keeps the feature off until the upgraded connection is
            // safe. A block that would be ignored is refused instead.
            return Err("websocket message inspection is not served yet".into());
        }
        for rule in p.rules.iter().chain(p.routes.iter().flat_map(|r| &r.rules)) {
            if let Action::Divert { upstream, .. } = &rule.action
                && self.peer_with(added, upstream, true).is_none()
            {
                return Err("divert requires a distinct honeypot".into());
            }
        }
        for ingress in &p.trust {
            if let ClientIpSource::Header { name } = &ingress.client_ip {
                http::HeaderName::from_bytes(name.as_bytes())?;
                if matches!(
                    name.as_str(),
                    "host"
                        | "authorization"
                        | "cookie"
                        | "content-length"
                        | "transfer-encoding"
                        | "connection"
                        | "content-type"
                        | "upgrade"
                ) {
                    return Err("invalid client address header".into());
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const KDL: &str = r#"policy "policy.kdl"
state "snapshots"
geo country="country.mmdb" asn="asn.mmdb" max_age=600
jwt route="orders" issuer="https://id.example" audience="api" jwks="keys.json" algorithm="RS256" max_age=600
metrics "127.0.0.1:9000"
listener bind="127.0.0.1:8080" mode="waf" fixed="app"
upstream name="app" address="192.0.2.1:80" honeypot=#false
"#;
    fn plain(address: &str) -> Option<Target> {
        Some(Target {
            address: address.parse().unwrap(),
            tls: None,
        })
    }

    fn with_tls(block: &str) -> Result<Config> {
        let text = format!("{KDL}upstream name=\"api\" address=\"192.0.2.2:443\" {block}\n");
        Config::parse(Format::Kdl, &text)
    }

    #[test]
    fn an_upstream_can_ask_for_tls() {
        let cfg = with_tls(r#"{ tls { server-name "API.Internal"; ca "ca.pem" } }"#).unwrap();
        let tls = cfg.upstreams[1].tls.as_ref().unwrap();
        assert_eq!(tls.server_name, "api.internal");
        assert_eq!(tls.ca.as_deref(), Some(Path::new("ca.pem")));
        let target = cfg.peer("api", false).unwrap();
        assert_eq!(target.tls, Some(1));
        let roots = with_tls(r#"{ tls { server-name "api" } }"#).unwrap();
        assert_eq!(roots.upstreams[1].tls.as_ref().unwrap().ca, None);
        for format in [Format::Json, Format::Toml] {
            let text = match format {
                Format::Json => serde_json::to_string(&cfg).unwrap(),
                _ => toml::to_string(&cfg).unwrap(),
            };
            assert_eq!(cfg, Config::parse(format, &text).unwrap());
        }
    }

    #[test]
    fn a_file_without_tls_is_read_as_before() {
        let cfg = Config::parse(Format::Kdl, KDL).unwrap();
        assert_eq!(cfg.upstreams[0].tls, None);
        assert_eq!(cfg.peer("app", false), plain("192.0.2.1:80"));
        // What a file without the block is written as has no trace of it.
        assert!(!serde_json::to_string(&cfg).unwrap().contains("tls"));
        // An upstream still takes no other child and no empty block.
        for block in ["{ }", "{ other }", "{ honeypot #true }"] {
            assert!(with_tls(block).is_err(), "{block}");
        }
        let child = KDL.replace("mode=\"waf\"", "mode=\"waf\" { tls { server-name \"a\" } }");
        assert!(Config::parse(Format::Kdl, &child).is_err());
    }

    #[test]
    fn tls_settings_that_cannot_be_verified_are_refused() {
        let long = format!("{}.example", "a".repeat(64));
        let longest = ["a".repeat(63).as_str(); 4].join(".");
        assert_eq!(longest.len(), 255);
        for name in [
            "",
            " ",
            "*",
            "*.example.com",
            "api_one.example",
            "api.example.",
            ".example",
            "a..b",
            "-a.example",
            "a-.example",
            "192.0.2.2",
            "exam ple",
            "a/b",
            "a:443",
            "caf\u{e9}.example",
            "a\\nb",
            long.as_str(),
            longest.as_str(),
        ] {
            let block = format!("{{ tls {{ server-name \"{name}\" }} }}");
            assert!(with_tls(&block).is_err(), "{name}");
        }
        assert!(
            with_tls(&format!(
                "{{ tls {{ server-name \"{}\" }} }}",
                &longest[2..]
            ))
            .is_ok()
        );
        for block in [
            // No name.
            "{ tls { } }",
            r#"{ tls { ca "ca.pem" } }"#,
            r#"{ tls { server-name "a"; ca "" } }"#,
            r#"{ tls { server-name "a"; server-name "b" } }"#,
            r#"{ tls { server-name "a" "b" } }"#,
            r#"{ tls { server-name 1 } }"#,
            r#"{ tls { server-name "a" }; tls { server-name "b" } }"#,
            r#"{ tls server-name="a" }"#,
            // Nothing turns the verification off.
            r#"{ tls { server-name "a"; verify #false } }"#,
            r#"{ tls { server-name "a"; insecure #true } }"#,
            r#"{ tls { server-name "a"; verify-hostname #false } }"#,
            r#"{ tls verify=#false { server-name "a" } }"#,
            r#"{ tls insecure=#true { server-name "a" } }"#,
            r#"{ tls { server-name "a" verify=#false } }"#,
            r#"{ tls { server-name "a" { verify #false } } }"#,
            r#"{ (insecure)tls { server-name "a" } }"#,
            r#"tls=#true"#,
            r#"tls="insecure""#,
            r#"verify=#false { tls { server-name "a" } }"#,
        ] {
            assert!(with_tls(block).is_err(), "{block}");
        }
        let json = serde_json::to_string(&with_tls(r#"{ tls { server-name "a" } }"#).unwrap());
        let json = json.unwrap();
        assert!(Config::parse(Format::Json, &json).is_ok());
        for field in ["verify", "insecure", "verify_hostname", "server_name"] {
            let text = json.replace(
                "\"server-name\"",
                &format!("\"{field}\":false,\"server-name\""),
            );
            assert!(Config::parse(Format::Json, &text).is_err(), "{field}");
        }
    }

    #[test]
    fn only_tls_upstreams_with_other_names_share_an_address() {
        let second = |rest: &str| {
            with_tls(&format!(
                "{{ tls {{ server-name \"a\" }} }}\nupstream name=\"two\" address=\"192.0.2.2:443\" {rest}"
            ))
        };
        assert!(second(r#"{ tls { server-name "b" } }"#).is_ok());
        // A honeypot is never at the address of an application.
        assert!(second(r#"honeypot=#true { tls { server-name "b" } }"#).is_err());
        let traps = with_tls(
            "honeypot=#true { tls { server-name \"a\" } }\nupstream name=\"two\" address=\"192.0.2.2:443\" honeypot=#true { tls { server-name \"b\" } }",
        );
        assert!(traps.is_ok());
        let plain_trap =
            format!("{KDL}upstream name=\"t\" address=\"192.0.2.1:80\" honeypot=#true\n");
        assert!(Config::parse(Format::Kdl, &plain_trap).is_err());
        assert!(second(r#"{ tls { server-name "A" } }"#).is_err());
        assert!(second("").is_err());
        // The plain one first.
        let text = format!(
            "{KDL}upstream name=\"two\" address=\"192.0.2.1:80\" {{ tls {{ server-name \"b\" }} }}\n"
        );
        assert!(Config::parse(Format::Kdl, &text).is_err());
        let metrics = r#"upstream name="m" address="127.0.0.1:9000" { tls { server-name "b" } }"#;
        assert!(Config::parse(Format::Kdl, &format!("{KDL}{metrics}\n")).is_err());
    }

    #[test]
    fn a_snapshot_cannot_take_an_upstream_with_tls() {
        let text = format!(
            "{KDL}upstream_network \"10.0.0.0/8\"\nupstream_network \"::ffff:10.0.0.0/104\"\nupstream name=\"api\" address=\"10.0.0.2:443\" {{ tls {{ server-name \"a\" }} }}\n"
        );
        let cfg = Config::parse(Format::Kdl, &text).unwrap();
        let kind = |name: &str, address: &str, honeypot| Added {
            name: name.into(),
            address: address.parse().unwrap(),
            honeypot,
        };
        let added = |name: &str, address: &str| kind(name, address, false);
        for (name, address) in [
            // Moved, the requests of `api` would leave in plain.
            ("api", "10.0.0.3:80"),
            // A name that reads like it.
            ("API", "10.0.0.3:80"),
            (" api ", "10.0.0.3:80"),
            ("api\t", "10.0.0.3:80"),
            // A new name on the socket of the TLS upstream, on another
            // port of its host, and on the same host written as IPv6.
            ("new", "10.0.0.2:443"),
            ("new", "10.0.0.2:80"),
            ("new", "[::ffff:10.0.0.2]:443"),
            ("new", "[::ffff:10.0.0.2]:80"),
        ] {
            for honeypot in [false, true] {
                let refused = cfg.check_upstreams(&[kind(name, address, honeypot)]);
                assert!(refused.is_err(), "{name:?} {address} {honeypot}");
            }
        }
        // The IPv6 form of another host is inside the allowed networks.
        let mapped = [added("new", "[::ffff:10.0.0.3]:80")];
        assert!(cfg.check_upstreams(&mapped).is_ok());
        let fine = [added("new", "10.0.0.3:80")];
        assert!(cfg.check_upstreams(&fine).is_ok());
        assert_eq!(cfg.peer_with(&fine, "new", false), plain("10.0.0.3:80"));
        assert_eq!(cfg.peer_with(&fine, "api", false).unwrap().tls, Some(1));
    }

    #[test]
    fn the_host_decides_where_upstreams_of_a_snapshot_may_point() {
        let added = |name: &str, address: &str, honeypot| Added {
            name: name.into(),
            address: address.parse().unwrap(),
            honeypot,
        };
        let app = [added("app", "10.1.2.3:8080", false)];
        // Without a network nothing of a snapshot is used.
        let closed = Config::parse(Format::Kdl, KDL).unwrap();
        assert!(closed.check_upstreams(&[]).is_ok());
        assert!(closed.check_upstreams(&app).is_err());

        let networks = "upstream_network \"10.0.0.0/8\"\nupstream_network \"127.0.0.0/8\"\nupstream name=\"trap\" address=\"192.0.2.9:80\" honeypot=#true\n";
        let open = Config::parse(Format::Kdl, &format!("{KDL}{networks}")).unwrap();
        assert_eq!(
            open,
            Config::parse(Format::Json, &serde_json::to_string(&open).unwrap()).unwrap()
        );
        assert!(open.check_upstreams(&app).is_ok());
        assert_eq!(open.peer_with(&app, "app", false), plain("10.1.2.3:8080"));
        assert_eq!(open.peer_with(&[], "app", false), plain("192.0.2.1:80"));
        assert_eq!(open.peer_with(&app, "trap", true), plain("192.0.2.9:80"));
        assert!(
            open.check_upstreams(&[added("new", "10.9.9.9:443", false)])
                .is_ok()
        );
        for refused in [
            // Outside of the networks, such as a metadata service.
            added("app", "169.254.169.254:80", false),
            added("app", "192.0.2.50:80", false),
            // The listener and the metrics address of this proxy.
            added("app", "127.0.0.1:8080", false),
            added("app", "127.0.0.1:9000", false),
            // The address that another upstream already has.
            added("other", "10.1.2.3:8080", false),
        ] {
            let mut list = app.to_vec();
            if refused.name == "app" {
                list.clear();
            }
            list.push(refused.clone());
            assert!(open.check_upstreams(&list).is_err(), "{refused:?}");
        }
        // A honeypot of the snapshot cannot be the application of the file.
        let same = [added("trap", "192.0.2.1:80", true)];
        let wide = Config::parse(
            Format::Kdl,
            &format!("{KDL}{networks}upstream_network \"192.0.2.0/24\"\n"),
        );
        assert!(wide.unwrap().check_upstreams(&same).is_err());
        let many = (0..65).map(|n| format!("upstream_network \"10.{n}.0.0/16\"\n"));
        let many: String = many.collect();
        assert!(Config::parse(Format::Kdl, &format!("{KDL}{many}")).is_err());
        assert!(Config::parse(Format::Kdl, &format!("{KDL}upstream_network \"ten\"\n")).is_err());
    }

    #[test]
    fn a_wide_network_does_not_allow_loopback_or_link_local_upstreams() {
        let added = |address: &str| Added {
            name: "new".into(),
            address: address.parse().unwrap(),
            honeypot: false,
        };
        let with = |networks: &[&str]| {
            let lines = networks
                .iter()
                .map(|n| format!("upstream_network \"{n}\"\n"));
            Config::parse(Format::Kdl, &format!("{KDL}{}", lines.collect::<String>())).unwrap()
        };
        let wide = with(&["0.0.0.0/0", "10.0.0.0/8", "::/0"]);
        for refused in [
            "127.0.0.1:80",
            "127.255.255.254:80",
            "[::1]:80",
            "[::ffff:127.0.0.1]:80",
            "[::127.0.0.1]:80",
            "[64:ff9b::7f00:1]:80",
            "[2002:7f00:1::]:80",
            "169.254.169.254:80",
            "169.254.0.1:80",
            "[::ffff:169.254.169.254]:80",
            "[64:ff9b::a9fe:a9fe]:80",
            "[fe80::1]:80",
            "[fd00:ec2::254]:80",
            "100.100.100.200:80",
            "224.0.0.1:80",
            "[ff02::1]:80",
            "255.255.255.255:80",
            "0.0.0.0:80",
            "[::]:80",
            "10.0.0.1:0",
        ] {
            assert!(
                wide.check_upstreams(&[added(refused)]).is_err(),
                "{refused}"
            );
        }
        for fine in [
            "10.0.0.1:80",
            "[::ffff:10.0.0.1]:80",
            "172.16.0.1:80",
            "192.168.0.1:80",
            "8.8.8.8:80",
            "[fd00::1]:80",
            "[2606:4700::1111]:80",
        ] {
            assert!(wide.check_upstreams(&[added(fine)]).is_ok(), "{fine}");
        }
        // A network inside the range is the word of the operator for it.
        let narrow = with(&["127.0.0.0/8", "169.254.0.0/16", "::1/128", "fe80::/10"]);
        for fine in [
            "127.0.0.1:80",
            "127.0.0.2:8080",
            "[::ffff:127.0.0.1]:80",
            "[::1]:80",
            "169.254.169.254:80",
            "[fe80::1]:80",
        ] {
            assert!(narrow.check_upstreams(&[added(fine)]).is_ok(), "{fine}");
        }
        // Both ways of writing an IPv4 network allow both ways of writing
        // an address in it.
        for network in ["10.0.0.0/8", "::ffff:10.0.0.0/104"] {
            for fine in ["10.0.0.3:80", "[::ffff:10.0.0.3]:80"] {
                let cfg = with(&[network]);
                assert!(
                    cfg.check_upstreams(&[added(fine)]).is_ok(),
                    "{fine} in {network}"
                );
            }
        }
    }

    #[test]
    fn two_ways_of_writing_one_address_are_one_address() {
        let added = |name: &str, address: &str, honeypot| Added {
            name: name.into(),
            address: address.parse().unwrap(),
            honeypot,
        };
        let networks = "upstream_network \"10.0.0.0/8\"\nupstream_network \"192.0.2.0/24\"\nupstream name=\"trap\" address=\"192.0.2.9:80\" honeypot=#true\n";
        let cfg = Config::parse(Format::Kdl, &format!("{KDL}{networks}")).unwrap();
        for list in [
            // An application at the honeypot of the file.
            vec![added("new", "[::ffff:192.0.2.9]:80", false)],
            // A honeypot at the application of the file.
            vec![added("decoy", "[::ffff:192.0.2.1]:80", true)],
            // Both in one snapshot.
            vec![
                added("new", "10.1.2.3:80", false),
                added("decoy", "[::ffff:10.1.2.3]:80", true),
            ],
            vec![
                added("new", "[::ffff:10.1.2.3]:80", false),
                added("other", "10.1.2.3:80", false),
            ],
        ] {
            let error = cfg.check_upstreams(&list).unwrap_err().to_string();
            assert_eq!(error, "two upstreams share an address", "{list:?}");
        }
        let apart = [
            added("new", "[::ffff:10.1.2.3]:80", false),
            added("decoy", "10.1.2.3:81", true),
        ];
        assert!(cfg.check_upstreams(&apart).is_ok());
        // The same in the file, and for the sockets of the proxy.
        for more in [
            "upstream name=\"b\" address=\"[::ffff:192.0.2.1]:80\"\n",
            "upstream name=\"b\" address=\"[::ffff:127.0.0.1]:9000\"\n",
            "upstream name=\"b\" address=\"[::ffff:127.0.0.1]:8080\"\n",
        ] {
            assert!(
                Config::parse(Format::Kdl, &format!("{KDL}{more}")).is_err(),
                "{more}"
            );
        }
    }

    #[test]
    fn a_socket_that_the_proxy_uses_is_not_an_upstream() {
        let added = |address: &str| Added {
            name: "new".into(),
            address: address.parse().unwrap(),
            honeypot: false,
        };
        let networks = "upstream_network \"10.0.0.0/8\"\nupstream_network \"127.0.0.0/8\"\nupstream_network \"::1/128\"\n";
        let line = "managed key=\"k\" url=\"https://10.0.0.7:8443\" ca=\"c\" token=\"t\"";
        let text = KDL.replace("policy \"policy.kdl\"", line);
        let text = format!("{text}{networks}store \"10.0.0.9:6379\"\n");
        let cfg = Config::parse(Format::Kdl, &text).unwrap();
        for refused in [
            // The listener and the metrics, also written as IPv6.
            "127.0.0.1:8080",
            "[::ffff:127.0.0.1]:8080",
            "127.0.0.1:9000",
            "[::ffff:127.0.0.1]:9000",
            // The shared store and the admin role.
            "10.0.0.9:6379",
            "[::ffff:10.0.0.9]:6379",
            "10.0.0.7:8443",
            "[::ffff:10.0.0.7]:8443",
        ] {
            let error = cfg.check_upstreams(&[added(refused)]).unwrap_err();
            assert!(
                error.to_string().contains("Arkgate uses"),
                "{refused}: {error}"
            );
        }
        for fine in [
            "127.0.0.1:8081",
            "10.0.0.9:6380",
            "10.0.0.7:8080",
            "10.0.0.8:8443",
        ] {
            assert!(cfg.check_upstreams(&[added(fine)]).is_ok(), "{fine}");
        }
    }

    #[test]
    fn an_aggregate_route_uses_declared_upstreams_only() {
        const POLICY: &str = r#"schema-version 1
route "orders" {
    match path="/dashboard"
    upstream "app"
    on-engine-error "fail-closed"
    aggregate-response {
        timeout "2s"
        backend "app" path="/a" key="a"
        backend "second" path="/b" key="b"
    }
}
"#;
        let compiled = || {
            arkgate_policy::compile::compile(
                &arkgate_config::kdl::from_str(POLICY).unwrap(),
                Path::new("."),
            )
            .unwrap()
        };
        let gateway = KDL.replace("mode=\"waf\" fixed=\"app\"", "mode=\"gateway\"");
        let config = Config::parse(Format::Kdl, &gateway).unwrap();
        // The second backend is not declared.
        assert!(config.check_policy(&compiled(), &[]).is_err());
        let added = Added {
            name: "second".into(),
            address: "10.1.2.3:8080".parse().unwrap(),
            honeypot: false,
        };
        let open = Config::parse(
            Format::Kdl,
            &(gateway.clone() + "upstream_network \"10.0.0.0/8\"\n"),
        )
        .unwrap();
        assert!(open.check_policy(&compiled(), &[added]).is_ok());
        // A honeypot is not a backend, even when it is declared.
        let trap = Config::parse(
            Format::Kdl,
            &(gateway.clone()
                + "upstream_network \"10.0.0.0/8\"\nupstream name=\"second\" address=\"10.9.9.9:80\" honeypot=#true\n"),
        )
        .unwrap();
        assert!(trap.check_policy(&compiled(), &[]).is_err());
        // Only a gateway listener serves the block.
        let waf = Config::parse(Format::Kdl, KDL).unwrap();
        assert!(waf.check_policy(&compiled(), &[]).is_err());
    }

    #[test]
    fn an_aggregate_route_fits_the_aggregate_memory() {
        // Two backends of 256 KiB each and an answer of `total` bytes.
        let policy = |total: u32| {
            let text = format!(
                r#"schema-version 1
route "orders" {{
    match path="/dashboard"
    upstream "app"
    on-engine-error "fail-closed"
    aggregate-response {{
        timeout "2s"
        max-bytes 262144
        max-total-bytes {total}
        backend "app" path="/a" key="a"
        backend "second" path="/b" key="b"
    }}
}}
"#
            );
            arkgate_policy::compile::compile(
                &arkgate_config::kdl::from_str(&text).unwrap(),
                Path::new("."),
            )
            .unwrap()
        };
        let added = || Added {
            name: "second".into(),
            address: "10.1.2.3:8080".parse().unwrap(),
            honeypot: false,
        };
        let config = |memory: &str| {
            let text = KDL.replace("mode=\"waf\" fixed=\"app\"", "mode=\"gateway\"")
                + "upstream_network \"10.0.0.0/8\"\n"
                + memory;
            Config::parse(Format::Kdl, &text).unwrap()
        };
        // Exactly the budget of one mebibyte. The start and every
        // snapshot go through this check, here with an upstream that a
        // snapshot adds.
        let one = config("aggregate-memory 1\n");
        assert!(one.check_policy(&policy(524_288), &[added()]).is_ok());
        // One byte more is one kibibyte more than there is.
        let error = one.check_policy(&policy(524_289), &[added()]).unwrap_err();
        assert_eq!(
            error.to_string(),
            "the aggregate route \"orders\" reserves 1025 KiB and aggregate-memory is 1024 KiB"
        );
        // The default is 64 MiB, which every route fits.
        assert!(
            config("")
                .check_policy(&policy(1 << 20), &[added()])
                .is_ok()
        );
        assert!(
            config("aggregate-memory 2\n")
                .check_policy(&policy(524_289), &[added()])
                .is_ok()
        );
    }

    #[test]
    fn a_policy_that_asks_for_ws_inspection_is_refused() {
        const POLICY: &str = r#"schema-version 1
route "orders" {
    match path="/socket"
    upstream "app"
    on-engine-error "fail-closed"
    ws-message {
        mode "shadow"
    }
}
"#;
        let compiled = arkgate_policy::compile::compile(
            &arkgate_config::kdl::from_str(POLICY).unwrap(),
            Path::new("."),
        )
        .unwrap();
        let config = Config::parse(
            Format::Kdl,
            &KDL.replace("mode=\"waf\" fixed=\"app\"", "mode=\"waf+gateway\""),
        )
        .unwrap();
        let error = config.check_policy(&compiled, &[]).unwrap_err();
        assert!(error.to_string().contains("not served yet"), "{error}");
    }

    #[test]
    fn formats_agree() {
        let cfg = Config::parse(
            Format::Kdl,
            &format!("{KDL}log_header \"X-App\"\nlog_header \"X-Version\""),
        )
        .unwrap();
        assert_eq!(cfg.log_headers, ["x-app", "x-version"]);
        assert_eq!(
            cfg,
            Config::parse(Format::Json, &serde_json::to_string(&cfg).unwrap()).unwrap()
        );
        assert_eq!(
            cfg,
            Config::parse(Format::Toml, &toml::to_string(&cfg).unwrap()).unwrap()
        );
    }
    #[test]
    fn log_headers_are_bounded_and_exclude_secrets() {
        let parse = |extra: &str| Config::parse(Format::Kdl, &format!("{KDL}{extra}"));
        for name in [
            "bad name",
            "",
            "Authorization",
            "Proxy-Authorization",
            "Cookie",
            "Set-Cookie",
            "X-Api-Key",
            "X-Auth-Token",
            "X-CSRF-Token",
            "X-XSRF-Token",
            "myTOKEN",
            "Secret-Id",
            "X-Password",
            "Session-ID",
        ] {
            assert!(parse(&format!("log_header \"{name}\"")).is_err(), "{name}");
        }
        assert!(parse("log_header x\nlog_header X").is_err());
        assert!(parse("log_details #false\nlog_header x").is_err());
        let eight = (0..8)
            .map(|i| format!("log_header x-{i}\n"))
            .collect::<String>();
        assert!(parse(&eight).is_ok());
        assert!(parse(&(eight + "log_header ninth")).is_err());
    }

    #[test]
    fn http2_settings_are_opt_in_and_round_trip() {
        let default = Config::parse(Format::Kdl, KDL).unwrap();
        let listener = &default.listeners[0];
        assert!(!listener.http2);
        assert_eq!(listener.http2_max_streams(), 100);
        assert_eq!(listener.http2_max_resets(), 20);
        assert_eq!(listener.http2_max_header_bytes(), 65536);
        assert_eq!(listener.http2_idle_timeout(), 60);

        let text = KDL.replace(
            "fixed=\"app\"",
            "fixed=\"app\" cert=\"cert.pem\" key=\"key.pem\" http2=#true http2-max-streams=7 http2-max-resets=8 http2-max-header-bytes=2048 http2-idle-timeout=9",
        );
        let cfg = Config::parse(Format::Kdl, &text).unwrap();
        let listener = &cfg.listeners[0];
        assert!(listener.http2);
        assert_eq!(listener.http2_max_streams(), 7);
        assert_eq!(listener.http2_max_resets(), 8);
        assert_eq!(listener.http2_max_header_bytes(), 2048);
        assert_eq!(listener.http2_idle_timeout(), 9);
        assert_eq!(
            cfg,
            Config::parse(Format::Json, &serde_json::to_string(&cfg).unwrap()).unwrap()
        );
        assert_eq!(
            cfg,
            Config::parse(Format::Toml, &toml::to_string(&cfg).unwrap()).unwrap()
        );
    }

    #[test]
    fn http2_settings_require_tls_and_bounded_values() {
        let parse = |extra: &str| {
            Config::parse(
                Format::Kdl,
                &KDL.replace("fixed=\"app\"", &format!("fixed=\"app\" {extra}")),
            )
        };
        assert!(parse("http2=#true").is_err());
        for setting in [
            "http2-max-streams=1",
            "http2-max-resets=1",
            "http2-max-header-bytes=1024",
            "http2-idle-timeout=1",
        ] {
            assert!(
                parse(&format!("cert=\"cert.pem\" key=\"key.pem\" {setting}")).is_err(),
                "{setting}"
            );
        }
        for setting in [
            "http2-max-streams=0",
            "http2-max-streams=1001",
            "http2-max-resets=0",
            "http2-max-resets=1001",
            "http2-max-header-bytes=1023",
            "http2-max-header-bytes=1048577",
            "http2-idle-timeout=0",
            "http2-idle-timeout=3601",
        ] {
            assert!(
                parse(&format!(
                    "cert=\"cert.pem\" key=\"key.pem\" http2=#true {setting}"
                ))
                .is_err(),
                "{setting}"
            );
        }
        for setting in [
            "http2-max-streams=1 http2-max-resets=1 http2-max-header-bytes=1024 http2-idle-timeout=1",
            "http2-max-streams=1000 http2-max-resets=1000 http2-max-header-bytes=1048576 http2-idle-timeout=3600",
        ] {
            assert!(
                parse(&format!(
                    "cert=\"cert.pem\" key=\"key.pem\" http2=#true {setting}"
                ))
                .is_ok(),
                "{setting}"
            );
        }
    }

    #[test]
    fn a_managed_source_replaces_the_policy_file() {
        let text = KDL.replace(
            "policy \"policy.kdl\"",
            "managed store=\"store\" key=\"signing.pub\"",
        );
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("arkgate.kdl");
        std::fs::write(&file, &text).unwrap();
        let cfg = Config::load(&file).unwrap();
        assert!(cfg.policy.is_none());
        let managed = cfg.managed.unwrap();
        assert_eq!(managed.store, Some(dir.path().join("store")));
        assert_eq!(managed.key, dir.path().join("signing.pub"));
    }
    fn remote(url: &str, rest: &str) -> String {
        let line = format!("managed key=\"k\" url=\"{url}\" {rest}");
        KDL.replace("policy \"policy.kdl\"", &line)
    }

    #[test]
    fn invalid_settings_are_rejected() {
        let pod = KDL.replace("127.0.0.1:9000", "0.0.0.0:9000") + "any_metrics_address #true\n";
        assert!(Config::parse(Format::Kdl, &pod).is_ok());
        let valid = remote("https://admin:443", "ca=\"c\" token=\"t\"");
        assert!(Config::parse(Format::Kdl, &valid).is_ok());
        let inside = KDL.replace("127.0.0.1:9000", "172.28.193.2:9000");
        assert!(Config::parse(Format::Kdl, &inside).is_ok());
        for text in [
            KDL.replace("127.0.0.1:8080", "0.0.0.0:8080"),
            KDL.replace("waf", "gateway"),
            KDL.replace("#false", "#true"),
            KDL.replace("mode=", "typo="),
            KDL.replace("192.0.2.1:80", "127.0.0.1:8080"),
            KDL.replace("fixed=", "fixed=\"app\" fixed="),
            KDL.replace("127.0.0.1:9000", "0.0.0.0:9000"),
            KDL.replace("127.0.0.1:9000", "192.0.2.1:9000"),
            KDL.replace("127.0.0.1:9000", "192.0.2.1:9000") + "any_metrics_address #true\n",
            KDL.replace("policy \"policy.kdl\"\n", ""),
            format!("{KDL}managed store=\"store\" key=\"signing.pub\"\n"),
            KDL.replace("policy \"policy.kdl\"", "managed store=\"store\""),
            KDL.replace("policy \"policy.kdl\"", "managed store=\"store\" key=\"\""),
            KDL.replace("policy \"policy.kdl\"", "managed key=\"k\""),
            KDL.replace(
                "policy \"policy.kdl\"",
                "managed store=\"s\" key=\"k\" token=\"t\"",
            ),
            remote("https://admin:443", "store=\"s\" ca=\"c\" token=\"t\""),
            remote("https://admin:443", "ca=\"c\""),
            remote("https://admin:443", "token=\"t\""),
            remote("http://admin:443", "ca=\"c\" token=\"t\""),
        ] {
            assert!(Config::parse(Format::Kdl, &text).is_err(), "{text}");
        }
    }

    #[test]
    fn a_listener_can_limit_its_head_time_and_connections() {
        let text = "state \"admin\"\npolicy \"policy.kdl\"\nmetrics \"127.0.0.1:9090\"\nlistener bind=\"127.0.0.1:8080\" mode=\"waf\" fixed=\"app\" head-timeout=1 max-connections=8\nupstream name=\"app\" address=\"127.0.0.1:9000\"\n";
        let config = Config::parse(Format::Kdl, text).unwrap();
        assert_eq!(config.listeners[0].head_timeout, Some(1));
        assert_eq!(config.listeners[0].max_connections, Some(8));
        for bad in ["head-timeout=0", "head-timeout=61"] {
            let text = text.replace("head-timeout=1", bad);
            assert!(Config::parse(Format::Kdl, &text).is_err(), "{bad}");
        }
    }
}
