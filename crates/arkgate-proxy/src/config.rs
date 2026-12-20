//! Startup-only settings. Policy files have a separate reload lifecycle.
use crate::{ListenerMode, snapshot::Result};
use arkgate_config::Format;
use arkgate_engine::{Action, CompiledPolicy, ir::ClientIpSource};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashSet,
    fs,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
};

/// An upstream that came with a snapshot.
pub type Added = arkgate_state::Upstream;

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
    /// Worker threads of each listener. The default is one per available CPU.
    #[serde(default)]
    pub threads: Option<u32>,
    pub listeners: Vec<Listener>,
    pub upstreams: Vec<Upstream>,
    /// The networks that an upstream of a snapshot may be in. Without one,
    /// a snapshot with upstreams is refused.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub upstream_networks: Vec<ipnet::IpNet>,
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
}

fn kdl_config(text: &str) -> Result<Config> {
    use serde_json::{Map, Value};
    let mut object = Map::new();
    let mut log_headers = Vec::new();
    let mut jwt = Vec::new();
    let mut listeners = Vec::new();
    let mut upstreams = Vec::new();
    let mut networks = Vec::new();
    for node in kdl::KdlDocument::parse_v2(text)?.nodes() {
        if node.ty().is_some() || node.children().is_some() {
            return Err("unexpected node type or children".into());
        }
        let name = node.name().value();
        let mut fields = Map::new();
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
                        "replicas" | "threads" | "cache-memory" | "aggregate-memory"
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
            "replicas" | "threads" | "cache-memory" | "aggregate-memory"
                if node.entries().len() == 1 && node.entries()[0].name().is_none() =>
            {
                if object
                    .insert(name.into(), fields.remove("").ok_or("expected a count")?)
                    .is_some()
                {
                    return Err("repeated replicas or threads".into());
                }
            }
            "store" | "metrics" | "any_metrics_address" | "log_details" | "state" | "policy"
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
    Ok(serde_json::from_value(Value::Object(object))?)
}

fn private(ip: IpAddr) -> bool {
    ip.is_loopback()
        || match ip {
            IpAddr::V4(v) => v.is_private(),
            IpAddr::V6(v) => v.is_unique_local(),
        }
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
        if cfg.replicas == Some(0) || cfg.store.is_some_and(|s| s.port() == 0 || !private(s.ip())) {
            return Err("invalid private store or replica count".into());
        }
        if cfg.listeners.is_empty()
            || cfg.upstreams.is_empty()
            || !(private(cfg.metrics.ip())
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
        let mut addresses = HashSet::from([cfg.metrics]);
        for u in &cfg.upstreams {
            if u.name.trim().is_empty()
                || !names.insert(&u.name)
                || !addresses.insert(u.address)
                || u.address.port() == 0
                || u.address.ip().is_unspecified()
            {
                return Err("invalid or repeated upstream".into());
            }
        }
        if cfg.upstream_networks.len() > 64 {
            return Err("at most 64 upstream networks".into());
        }
        for l in &cfg.listeners {
            if !addresses.insert(l.bind) || l.bind.port() == 0 {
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
                || (!private(l.bind.ip()) && l.ca.is_none())
            {
                return Err(
                    "public listeners require mutual TLS, TLS requires certificate and key".into(),
                );
            }
            if (l.mode == ListenerMode::Waf) != l.fixed.is_some()
                || l.fixed
                    .as_ref()
                    .is_some_and(|n| cfg.peer(n, false).is_none())
            {
                return Err("only waf listeners require a fixed application upstream".into());
            }
            if !(1..=60).contains(&l.head_timeout.unwrap_or(10)) {
                return Err("head-timeout is 1 to 60 seconds".into());
            }
        }
        Ok(cfg)
    }

    pub fn peer(&self, name: &str, honeypot: bool) -> Option<SocketAddr> {
        self.upstreams
            .iter()
            .find(|u| u.name == name && u.honeypot == honeypot)
            .map(|u| u.address)
    }

    /// The address of an upstream, with those of the snapshot before those
    /// of the file.
    pub fn peer_with(&self, added: &[Added], name: &str, honeypot: bool) -> Option<SocketAddr> {
        let found = added
            .iter()
            .find(|u| u.name == name && u.honeypot == honeypot);
        found
            .map(|u| u.address)
            .or_else(|| self.peer(name, honeypot))
    }

    /// Whether this host lets the upstreams of a snapshot be used. The host
    /// decides where traffic may go, see ADR 0037.
    pub fn check_upstreams(&self, added: &[Added]) -> Result<()> {
        if added.is_empty() {
            return Ok(());
        }
        if self.upstream_networks.is_empty() {
            return Err("the snapshot carries upstreams and this proxy allows no network".into());
        }
        // The addresses that the proxy itself listens on. A listener on
        // every address is also reached over loopback.
        let own = self.listeners.iter().map(|l| l.bind).chain([self.metrics]);
        let own: Vec<SocketAddr> = own.collect();
        let mine = |address: &SocketAddr| {
            own.iter().any(|bind| {
                let everywhere = bind.ip().is_unspecified() && address.ip().is_loopback();
                bind.port() == address.port() && (bind.ip() == address.ip() || everywhere)
            })
        };
        for upstream in added {
            let address = &upstream.address;
            if !self
                .upstream_networks
                .iter()
                .any(|n| n.contains(&address.ip()))
            {
                return Err(format!(
                    "the upstream {} is outside the allowed networks",
                    upstream.name
                )
                .into());
            }
            if mine(address) || address.port() == 0 || address.ip().is_unspecified() {
                return Err(format!("the upstream {} points at this proxy", upstream.name).into());
            }
        }
        // As in the file, no two upstreams share an address, so that a
        // honeypot is never the application.
        let kept = self.upstreams.iter().filter(|u| {
            self.peer_with(added, &u.name, u.honeypot) == Some(u.address)
                && !added
                    .iter()
                    .any(|a| a.name == u.name && a.honeypot == u.honeypot)
        });
        let mut addresses = HashSet::new();
        if !kept
            .map(|u| u.address)
            .chain(added.iter().map(|u| u.address))
            .all(|a| addresses.insert(a))
        {
            return Err("two upstreams share an address".into());
        }
        Ok(())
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
        if gateway
            && p.routes
                .iter()
                .any(|r| self.peer_with(added, &r.upstream, false).is_none())
        {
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
                if self.peer_with(added, &backend.upstream, false).is_none() {
                    return Err("unknown aggregate backend".into());
                }
            }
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
        assert_eq!(
            open.peer_with(&app, "app", false),
            Some("10.1.2.3:8080".parse().unwrap())
        );
        assert_eq!(
            open.peer_with(&[], "app", false),
            Some("192.0.2.1:80".parse().unwrap())
        );
        assert_eq!(
            open.peer_with(&app, "trap", true),
            Some("192.0.2.9:80".parse().unwrap())
        );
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
