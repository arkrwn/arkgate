//! The model of a pool in the process file: an upstream with
//! several endpoints. This module reads and checks it. Nothing here opens a
//! connection or looks a name up.
use super::tuning::{self, Breaker, Dns, Health, Limit, NoHealthy, Outlier, Retry};
use crate::{
    config::{Config, UpstreamTls, check_tls},
    snapshot::Result,
};
use arkgate_state::address;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::{collections::HashSet, net::SocketAddr};

/// Most pools of one process.
pub const MAX_POOLS: usize = 64;
/// Most endpoints of one pool.
pub const MAX_ENDPOINTS: usize = 32;
/// Most endpoints of all pools of one process together.
pub const MAX_ENDPOINTS_TOTAL: usize = 512;
/// The largest weight of an endpoint. The smallest is 1.
pub const MAX_WEIGHT: u32 = 100;
/// Most bytes of the name of a pool. It is a label of metrics later.
const MAX_NAME: usize = 64;

/// An upstream with several endpoints.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct Pool {
    pub name: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub endpoints: Vec<Endpoint>,
    /// TLS to every endpoint of the pool: one server name and one set of
    /// authorities, as for a single upstream.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<UpstreamTls>,
    /// The other source of endpoints. A pool has this or `endpoints`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns: Option<Dns>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health: Option<Health>,
    /// The statuses of a probe that count as healthy. Without them 200 to
    /// 299 do.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub health_status: Vec<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub on_no_healthy: Option<NoHealthy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outlier: Option<Outlier>,
    /// Statuses that count as a failure of an endpoint, from 502, 503, 504.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub outlier_status: Vec<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub breaker: Option<Breaker>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry: Option<Retry>,
    /// Methods that are retried besides the safe ones, from PUT and DELETE.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub retry_method: Vec<String>,
    /// Statuses that are retried, from 502, 503 and 504.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub retry_status: Vec<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<Limit>,
}

/// One address of a pool.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Endpoint {
    #[serde(deserialize_with = "socket")]
    pub address: SocketAddr,
    /// Its share of the requests of the pool, 1 to 100.
    #[serde(default = "one")]
    pub weight: u32,
}

fn one() -> u32 {
    1
}

/// An address with a port. A name is refused in words of its own, because
/// it is the mistake that is made first.
fn socket<'de, D: serde::Deserializer<'de>>(from: D) -> std::result::Result<SocketAddr, D::Error> {
    let text = String::deserialize(from)?;
    let name = "an endpoint is an address with a port, and a name is not looked up";
    text.parse().map_err(|_| serde::de::Error::custom(name))
}

impl Pool {
    /// The places of its endpoints for the rule that no two upstreams share
    /// an address. An endpoint never shares one, also not with `tls` and
    /// another server name, and it is never a honeypot. A pool with a `dns`
    /// line has the address that stands for it, so that no upstream can be
    /// written there.
    pub(crate) fn places(
        &self,
        index: usize,
    ) -> impl Iterator<Item = (SocketAddr, Option<&str>, bool)> {
        let stands = self.dns.as_ref().map(|dns| stand_in(index, dns.port));
        let fixed = self.endpoints.iter().map(|e| e.address);
        fixed.chain(stands).map(|address| (address, None, false))
    }
}

/// The address that stands for the pool at `index` of the file when it has
/// a `dns` line and so no first endpoint. It is in `100::/64`, the prefix
/// whose packets every router discards (RFC 6666), so a mistake that would
/// dial it reaches nothing. A request never goes there: the pool gives it an
/// endpoint of the last answer or refuses it.
pub fn stand_in(index: usize, port: u16) -> SocketAddr {
    let low = u16::try_from(index + 1).unwrap_or(u16::MAX);
    SocketAddr::from(([0x100, 0, 0, 0, 0, 0, 0, low], port))
}

/// The values without a name and the properties of one line.
pub(crate) fn line(node: &kdl::KdlNode) -> Result<(Vec<Value>, Map<String, Value>)> {
    if node.ty().is_some() {
        return Err("unexpected annotation".into());
    }
    let (mut values, mut fields) = (Vec::new(), Map::new());
    for entry in node.entries() {
        if entry.ty().is_some() {
            return Err("unexpected annotation".into());
        }
        let value = match entry.value() {
            kdl::KdlValue::String(s) => Value::String(s.clone()),
            kdl::KdlValue::Integer(i) => Value::from(u32::try_from(*i)?),
            kdl::KdlValue::Bool(b) => Value::Bool(*b),
            _ => return Err("expected a string, a whole number or a boolean".into()),
        };
        match entry.name() {
            None => values.push(value),
            Some(name) => {
                if fields.insert(name.value().to_owned(), value).is_some() {
                    return Err("repeated property".into());
                }
            }
        }
    }
    Ok((values, fields))
}

/// The words for a pool or a split in an error. A name is shown only when
/// the file may keep it, since an error can come before the check of the
/// name and the name would then be untrusted text.
pub(crate) fn named(kind: &str, fields: &Map<String, Value>) -> String {
    let name = fields.get("name").and_then(Value::as_str).unwrap_or("");
    let plain = !name.trim().is_empty() && !name.chars().any(char::is_control);
    if plain && name.len() <= MAX_NAME {
        format!("the {kind} {name}")
    } else {
        format!("a {kind}")
    }
}

/// `upstream name="app" { ... }`, as the object that serde reads.
pub(crate) fn kdl_pool(node: &kdl::KdlNode) -> Result<Value> {
    let (values, mut pool) = line(node)?;
    if !values.is_empty() {
        return Err("a pool takes a name and a block".into());
    }
    if pool.contains_key("honeypot") {
        return Err("a honeypot is a single upstream and never a pool".into());
    }
    // The other settings are lines of the block. A property with one of
    // their names would be taken for the line and lost.
    if pool
        .keys()
        .any(|key| !matches!(key.as_str(), "name" | "honeypot"))
    {
        return Err(format!("{} takes no such property", named("pool", &pool)).into());
    }
    let mut endpoints = Vec::new();
    for child in node.children().map_or(&[][..], |c| c.nodes()) {
        let name = child.name().value();
        if name == "tls" {
            if pool
                .insert(name.into(), crate::config::tls_block(child)?)
                .is_some()
            {
                return Err("a pool has at most one tls block".into());
            }
            continue;
        }
        let (mut values, mut fields) = line(child)?;
        if child.children().is_some() {
            let text = format!("{} takes no block on a line", named("pool", &pool));
            return Err(text.into());
        }
        let value = match name {
            "endpoint" if values.len() == 1 => {
                fields.insert("address".into(), values.remove(0));
                endpoints.push(Value::Object(fields));
                continue;
            }
            "endpoint" => return Err("endpoint takes one address".into()),
            "dns" if values.len() == 1 => {
                fields.insert("name".into(), values.remove(0));
                Value::Object(fields)
            }
            "health" | "outlier" | "breaker" | "retry" | "limit" if values.is_empty() => {
                Value::Object(fields)
            }
            "outlier-status" | "retry-status" | "retry-method" | "health-status"
                if fields.is_empty() && !values.is_empty() =>
            {
                Value::Array(values)
            }
            "on-no-healthy" if values.len() == 1 && fields.is_empty() => values.remove(0),
            "dns" | "health" | "outlier" | "breaker" | "retry" | "limit" | "outlier-status"
            | "retry-status" | "retry-method" | "on-no-healthy" | "health-status" => {
                return Err(
                    format!("the line {name} of a pool has values that it does not take").into(),
                );
            }
            _ => {
                let text = format!("{} has a line that it does not take", named("pool", &pool));
                return Err(text.into());
            }
        };
        if pool.insert(name.into(), value).is_some() {
            return Err(format!("a pool has {name} at most once").into());
        }
    }
    pool.insert("endpoints".into(), Value::Array(endpoints));
    Ok(Value::Object(pool))
}

/// Checks the pools of a process file and makes their TLS settings ready.
///
/// Every endpoint passes `address::upstream` with the networks of the file
/// and the sockets that the proxy uses, the same rule as for an upstream of
/// a snapshot. A pool therefore needs an `upstream_network`. That two
/// endpoints never share an address is checked by the caller, together
/// with the single upstreams.
pub(crate) fn check(cfg: &mut Config) -> Result<()> {
    if cfg.pools.len() > MAX_POOLS {
        return Err("at most 64 pools".into());
    }
    let used = cfg.used();
    let networks = &cfg.upstream_networks;
    // One namespace of names for single upstreams and pools.
    let mut names: HashSet<&str> = cfg.upstreams.iter().map(|u| u.name.as_str()).collect();
    if !cfg.pools.iter().all(|p| names.insert(&p.name)) {
        return Err("invalid or repeated upstream".into());
    }
    let (mut total, mut asking) = (0, 0);
    for pool in &mut cfg.pools {
        let name = pool.name.as_str();
        let plain = !name.trim().is_empty() && !name.chars().any(char::is_control);
        if !plain || name.len() > MAX_NAME {
            return Err("a pool needs a name of at most 64 bytes".into());
        }
        if pool.endpoints.len() > MAX_ENDPOINTS {
            return Err(format!("the pool {name} has more than 32 endpoints").into());
        }
        // An answer of a resolver counts with the most that it may bring.
        let found = pool.dns.as_ref().map_or(0, |dns| dns.max as usize);
        total += pool.endpoints.len().saturating_add(found);
        asking += usize::from(pool.dns.is_some());
        if networks.is_empty() {
            let text = "needs an upstream_network that its endpoints are in";
            return Err(format!("the pool {name} {text}").into());
        }
        for endpoint in &pool.endpoints {
            if !(1..=MAX_WEIGHT).contains(&endpoint.weight) {
                return Err(format!("the weight of an endpoint of {name} is 1 to 100").into());
            }
            if endpoint.address.port() == 0 {
                return Err(format!("the upstream {name} needs a port").into());
            }
            address::upstream(endpoint.address, networks, &used)
                .map_err(|refusal| refusal.explain(name))?;
        }
        if let Some(tls) = &mut pool.tls {
            check_tls(tls)?;
        }
        pool.tune()?;
    }
    if asking > tuning::MAX_DNS_POOLS {
        return Err("at most 16 pools with a dns line".into());
    }
    if total > MAX_ENDPOINTS_TOTAL {
        return Err("at most 512 endpoints in all pools together".into());
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::{config::Added, upstream::Trust};
    use arkgate_config::Format;
    use pingora::upstreams::peer::Peer;

    /// A process file of before, with the networks that pools need.
    pub(crate) const BASE: &str = r#"policy "policy.kdl"
state "snapshots"
metrics "127.0.0.1:9000"
listener bind="127.0.0.1:8080" mode="gateway"
upstream_network "10.20.0.0/16"
upstream name="old" address="192.0.2.1:80"
"#;

    pub(crate) fn parse(rest: &str) -> Result<Config> {
        Config::parse(Format::Kdl, &format!("{BASE}{rest}\n"))
    }

    pub(crate) fn refusal(rest: &str) -> String {
        parse(rest).expect_err(rest).to_string()
    }

    /// A pool `name` with the endpoints `first` to `last` of the row `row`.
    pub(crate) fn pool(name: &str, row: usize, count: usize) -> String {
        let line = |i: usize| format!("endpoint \"10.20.{row}.{}:80\"\n", i + 1);
        let lines: String = (0..count).map(line).collect();
        format!("upstream name=\"{name}\" {{\n{lines}}}\n")
    }

    #[test]
    fn a_pool_of_one_endpoint_gives_the_peer_of_a_single_upstream() {
        let dir = tempfile::tempdir().unwrap();
        let ca = dir.path().join("ca.pem");
        let (pem, _) = crate::upstream::tests::identity("authority");
        std::fs::write(&ca, pem).unwrap();
        let ca = ca.to_str().unwrap();
        for tls in [
            String::new(),
            "tls { server-name \"App.Internal\" }".to_owned(),
            format!("tls {{ server-name \"app.internal\"; ca {ca:?} }}"),
        ] {
            let block = if tls.is_empty() {
                String::new()
            } else {
                format!("{{ {tls} }}")
            };
            let single = format!("upstream name=\"app\" address=\"10.20.0.5:8080\" {block}");
            let pooled = format!("upstream name=\"app\" {{ endpoint \"10.20.0.5:8080\"; {tls} }}");
            let peers: Vec<_> = [single, pooled]
                .iter()
                .map(|text| {
                    let cfg = parse(text).unwrap();
                    assert_eq!(cfg.unserved(), None);
                    assert_eq!(cfg.peer("app", true), None, "a pool is no honeypot");
                    let target = cfg.peer("app", false).unwrap();
                    assert_eq!(target.tls.is_some(), !tls.is_empty());
                    Trust::of(&cfg).unwrap().peer(target).unwrap()
                })
                .collect();
            let (old, new) = (&peers[0], &peers[1]);
            assert_eq!(old.to_string(), new.to_string(), "{tls}");
            assert_eq!(old.sni(), new.sni());
            assert_eq!(old.tls(), new.tls());
            assert_eq!(old.group_key, new.group_key);
            // The key that Pingora keeps and reuses connections by.
            assert_eq!(old.reuse_hash(), new.reuse_hash(), "{tls}");
            assert_eq!(old.get_ca().is_some(), new.get_ca().is_some());
            assert_eq!(old.options.verify_cert, new.options.verify_cert);
            assert_eq!(old.options.verify_hostname, new.options.verify_hostname);
        }
    }

    #[test]
    fn pools_that_differ_in_trust_share_no_connection() {
        let key = |name: &str, server: &str| {
            let text = format!(
                "upstream name=\"{name}\" {{ endpoint \"10.20.0.5:8443\"; tls {{ server-name \"{server}\" }} }}"
            );
            let cfg = parse(&text).unwrap();
            let target = cfg.peer(name, false).unwrap();
            // The old upstream has no TLS, so the pool is the second entry.
            assert_eq!(target.tls, Some(1));
            Trust::of(&cfg).unwrap().peer(target).unwrap().reuse_hash()
        };
        let keys: HashSet<u64> = [
            ("a", "a.internal"),
            ("a", "b.internal"),
            ("b", "a.internal"),
        ]
        .iter()
        .map(|(name, server)| key(name, server))
        .collect();
        assert_eq!(keys.len(), 3);
        let plain = parse("upstream name=\"a\" { endpoint \"10.20.0.5:8443\" }").unwrap();
        let target = plain.peer("a", false).unwrap();
        let plain = Trust::of(&plain).unwrap().peer(target).unwrap();
        assert!(!plain.tls() && !keys.contains(&plain.reuse_hash()));
    }

    #[test]
    fn a_file_of_before_is_written_as_before() {
        let cfg = parse("").unwrap();
        assert!(cfg.pools.is_empty());
        let json = serde_json::to_string(&cfg).unwrap();
        assert!(!json.contains("pools") && !json.contains("endpoint"));
        assert!(!toml::to_string(&cfg).unwrap().contains("pools"));
        assert_eq!(cfg, Config::parse(Format::Json, &json).unwrap());
        // The forms of before keep their answers.
        for old in [
            "upstream name=\"x\"",
            "upstream name=\"x\" address=\"10.20.0.1:80\" { }",
            "upstream name=\"x\" address=\"10.20.0.1:80\" { endpoint \"10.20.0.2:80\" }",
        ] {
            assert!(parse(old).is_err(), "{old}");
        }
    }

    #[test]
    fn the_formats_agree_on_a_pool() {
        let text = "upstream name=\"app\" {\n endpoint \"10.20.7.10:8080\" weight=2\n \
                    endpoint \"10.20.7.11:8080\"\n tls { server-name \"app.internal\" }\n}";
        let cfg = parse(text).unwrap();
        let weights: Vec<u32> = cfg.pools[0].endpoints.iter().map(|e| e.weight).collect();
        assert_eq!(weights, [2, 1]);
        assert_eq!(
            cfg,
            Config::parse(Format::Json, &serde_json::to_string(&cfg).unwrap()).unwrap()
        );
        assert_eq!(
            cfg,
            Config::parse(Format::Toml, &toml::to_string(&cfg).unwrap()).unwrap()
        );
        // A file can have pools only.
        let only = BASE.replace("upstream name=\"old\" address=\"192.0.2.1:80\"\n", "");
        assert!(Config::parse(Format::Kdl, &format!("{only}{text}\n")).is_ok());
        assert!(Config::parse(Format::Kdl, &only).is_err());
    }

    #[test]
    fn a_pool_with_more_than_one_endpoint_is_served() {
        for count in [2, MAX_ENDPOINTS] {
            let cfg = parse(&pool("app", 0, count)).unwrap();
            assert_eq!(cfg.unserved(), None);
            // The first endpoint stands for the pool until one is chosen.
            let first = cfg.peer("app", false).unwrap();
            assert_eq!(first.address, cfg.pools[0].endpoints[0].address);
        }
    }

    #[test]
    fn the_number_of_endpoints_and_pools_is_bounded() {
        assert!(parse(&pool("app", 0, MAX_ENDPOINTS)).is_ok());
        let over = refusal(&pool("app", 0, MAX_ENDPOINTS + 1));
        assert_eq!(over, "the pool app has more than 32 endpoints");
        assert_eq!(
            refusal("upstream name=\"app\" { }"),
            "the pool app needs endpoint lines or one dns line"
        );
        // 16 pools of 32 are 512 endpoints, and one more is one too many.
        let full: String = (0..16)
            .map(|row| pool(&format!("p{row}"), row, 32))
            .collect();
        assert!(parse(&full).is_ok());
        let over = refusal(&format!("{full}{}", pool("last", 16, 1)));
        assert_eq!(over, "at most 512 endpoints in all pools together");
        let pools = |count: usize| -> String {
            (0..count)
                .map(|row| pool(&format!("p{row}"), row, 1))
                .collect()
        };
        assert_eq!(parse(&pools(MAX_POOLS)).unwrap().pools.len(), 64);
        assert_eq!(refusal(&pools(MAX_POOLS + 1)), "at most 64 pools");
    }

    #[test]
    fn a_weight_is_1_to_100() {
        let weighted = |weight: &str| {
            format!("upstream name=\"app\" {{ endpoint \"10.20.0.1:80\" weight={weight} }}")
        };
        for weight in ["1", "2", "100"] {
            let cfg = parse(&weighted(weight)).unwrap();
            assert_eq!(cfg.pools[0].endpoints[0].weight.to_string(), weight);
        }
        for weight in ["0", "101", "4294967295"] {
            let error = refusal(&weighted(weight));
            assert_eq!(
                error, "the weight of an endpoint of app is 1 to 100",
                "{weight}"
            );
        }
        for weight in ["-1", "4294967296", "1.5", "\"2\"", "#true"] {
            assert!(parse(&weighted(weight)).is_err(), "{weight}");
        }
        let json = serde_json::to_string(&parse(&weighted("7")).unwrap()).unwrap();
        for weight in ["0", "101", "-1", "1.5", "\"7\"", "null"] {
            let text = json.replace("\"weight\":7", &format!("\"weight\":{weight}"));
            assert_ne!(text, json);
            assert!(Config::parse(Format::Json, &text).is_err(), "{weight}");
        }
    }

    #[test]
    fn no_two_endpoints_share_an_address() {
        let two = |a: &str, b: &str| {
            format!("upstream name=\"app\" {{ endpoint \"{a}\"; endpoint \"{b}\" }}")
        };
        assert!(parse(&two("10.20.0.1:80", "10.20.0.1:81")).is_ok());
        for (a, b) in [
            ("10.20.0.1:80", "10.20.0.1:80"),
            // The same socket, written as IPv6.
            ("10.20.0.1:80", "[::ffff:10.20.0.1]:80"),
            ("[::ffff:a14:1]:80", "[::ffff:10.20.0.1]:80"),
        ] {
            assert_eq!(
                refusal(&two(a, b)),
                "invalid or repeated upstream",
                "{a} {b}"
            );
            // Also across pools, and with a single upstream on either side.
            let across = format!(
                "upstream name=\"a\" {{ endpoint \"{a}\" }}\nupstream name=\"b\" {{ endpoint \"{b}\" }}"
            );
            assert!(parse(&across).is_err(), "{a} {b}");
            for text in [
                format!(
                    "upstream name=\"a\" address=\"{a}\"\nupstream name=\"b\" {{ endpoint \"{b}\" }}"
                ),
                format!(
                    "upstream name=\"b\" {{ endpoint \"{b}\" }}\nupstream name=\"a\" address=\"{a}\""
                ),
                format!(
                    "upstream name=\"a\" address=\"{a}\" honeypot=#true\nupstream name=\"b\" {{ endpoint \"{b}\" }}"
                ),
            ] {
                assert!(parse(&text).is_err(), "{text}");
            }
        }
        // Server names do not let an endpoint share an address, as they do
        // for two single upstreams.
        let named = |name: &str| format!("tls {{ server-name \"{name}\" }}");
        let single = format!(
            "upstream name=\"a\" address=\"10.20.0.1:443\" {{ {} }}",
            named("a")
        );
        let other = format!(
            "upstream name=\"c\" address=\"10.20.0.1:443\" {{ {} }}",
            named("c")
        );
        let pooled = format!(
            "upstream name=\"b\" {{ endpoint \"10.20.0.1:443\"; {} }}",
            named("b")
        );
        assert!(parse(&format!("{single}\n{other}")).is_ok());
        assert!(parse(&format!("{single}\n{pooled}")).is_err());
        assert!(parse(&format!("{pooled}\n{single}")).is_err());
        assert!(parse(&format!("{single}\n{other}\n{pooled}")).is_err());
        // Two pools never share an endpoint address either, also not with
        // different server names.
        let first = format!(
            "upstream name=\"p1\" {{ endpoint \"10.20.0.1:443\"; {} }}",
            named("a")
        );
        let second = format!(
            "upstream name=\"p2\" {{ endpoint \"10.20.0.1:443\"; {} }}",
            named("b")
        );
        assert!(parse(&format!("{first}\n{second}")).is_err());
    }

    #[test]
    fn every_endpoint_passes_the_address_rule() {
        let at = |address: &str| format!("upstream name=\"app\" {{ endpoint \"{address}\" }}");
        let wide = "upstream_network \"0.0.0.0/0\"\nupstream_network \"::/0\"\n";
        for (networks, address, reason) in [
            ("", "10.21.0.1:80", "outside the allowed networks"),
            ("", "192.0.2.9:80", "outside the allowed networks"),
            ("", "[fd00::1]:80", "outside the allowed networks"),
            // An IPv4 address written as IPv6 needs the IPv4 network.
            (
                "upstream_network \"::/0\"\n",
                "[::ffff:10.21.0.1]:80",
                "outside",
            ),
            (wide, "127.0.0.1:80", "loopback address"),
            (wide, "[::1]:80", "loopback address"),
            (wide, "[::ffff:127.0.0.1]:80", "loopback address"),
            (wide, "169.254.169.254:80", "link-local address"),
            (wide, "[fe80::1]:80", "link-local address"),
            (wide, "0.0.0.0:80", "never an upstream"),
            (wide, "[::]:80", "never an upstream"),
            (wide, "224.0.0.1:80", "never an upstream"),
            (wide, "255.255.255.255:80", "never an upstream"),
            (wide, "10.20.0.1:0", "needs a port"),
            // The sockets of the proxy itself.
            (wide, "127.0.0.1:8080", "loopback"),
            (
                "upstream_network \"127.0.0.0/8\"\n",
                "127.0.0.1:8080",
                "that Arkgate uses",
            ),
            (
                "upstream_network \"127.0.0.0/8\"\n",
                "127.0.0.1:9000",
                "that Arkgate uses",
            ),
            (
                "upstream_network \"127.0.0.0/8\"\n",
                "[::ffff:127.0.0.1]:9000",
                "that Arkgate uses",
            ),
        ] {
            let error = refusal(&format!("{networks}{}", at(address)));
            assert!(error.contains(reason), "{address}: {error}");
            assert!(error.contains("app"), "{error}");
        }
        assert!(parse(&at("10.20.255.255:80")).is_ok());
        assert!(parse(&format!("{wide}{}", at("192.0.2.9:80"))).is_ok());
        let near = format!("upstream_network \"127.0.0.0/8\"\n{}", at("127.0.0.1:8081"));
        assert!(parse(&near).is_ok());
        // Without a network there is no pool, and a listener on every
        // address is also the loopback address.
        let bare = BASE.replace("upstream_network \"10.20.0.0/16\"\n", "");
        let error = Config::parse(Format::Kdl, &format!("{bare}{}\n", at("10.20.0.1:80")));
        assert!(
            error
                .unwrap_err()
                .to_string()
                .contains("needs an upstream_network")
        );
        let any = BASE.replace(
            "bind=\"127.0.0.1:8080\"",
            "bind=\"0.0.0.0:8080\" cert=\"c\" key=\"k\" ca=\"a\"",
        );
        let text = format!(
            "{any}upstream_network \"127.0.0.0/8\"\n{}\n",
            at("127.0.0.1:8080")
        );
        let error = Config::parse(Format::Kdl, &text).unwrap_err().to_string();
        assert!(error.contains("that Arkgate uses"), "{error}");
    }

    #[test]
    fn a_pool_is_never_a_honeypot_and_takes_nothing_unknown() {
        let error = refusal("upstream name=\"trap\" honeypot=#true { endpoint \"10.20.0.1:80\" }");
        assert_eq!(error, "a honeypot is a single upstream and never a pool");
        assert!(
            parse("upstream name=\"trap\" honeypot=#false { endpoint \"10.20.0.1:80\" }").is_err()
        );
        let json = serde_json::to_string(&parse(&pool("app", 0, 1)).unwrap()).unwrap();
        for extra in [
            "\"honeypot\":true",
            "\"honeypot\":false",
            "\"address\":\"10.20.0.9:80\"",
        ] {
            let text = json.replace("\"endpoints\"", &format!("{extra},\"endpoints\""));
            assert_ne!(text, json);
            assert!(Config::parse(Format::Json, &text).is_err(), "{extra}");
        }
        for block in [
            "endpoint",
            "endpoint \"10.20.0.1:80\" \"10.20.0.2:80\"",
            "endpoint \"10.20.0.1:80\" { }",
            "endpoint \"10.20.0.1:80\" port=80",
            "endpoint \"10.20.0.1:80\" weight=1 weight=2",
            "endpoint address=\"10.20.0.1:80\"",
            "(x)endpoint \"10.20.0.1:80\"",
            "endpoint (x)\"10.20.0.1:80\"",
            "endpoint \"10.20.0.1:80\"; other",
            "endpoint \"10.20.0.1:80\"; address \"10.20.0.2:80\"",
            "endpoint \"10.20.0.1:80\"; honeypot #true",
            "endpoint \"10.20.0.1:80\"; tls",
            "endpoint \"10.20.0.1:80\"; tls { }",
            "endpoint \"10.20.0.1:80\"; tls { server-name \"10.20.0.1\" }",
            "endpoint \"10.20.0.1:80\"; tls { server-name \"a\" }; tls { server-name \"a\" }",
            "endpoint \"10.20.0.1:80\"; tls { server-name \"a\"; verify #false }",
        ] {
            assert!(
                parse(&format!("upstream name=\"app\" {{ {block} }}")).is_err(),
                "{block}"
            );
        }
        for name in [
            "app.internal:80",
            "localhost:80",
            "10.20.0.1",
            "10.20.0.1:http",
        ] {
            let error = refusal(&format!("upstream name=\"app\" {{ endpoint \"{name}\" }}"));
            assert!(error.contains("a name is not looked up"), "{error}");
        }
        // One namespace of names, bounded and without control characters.
        for name in ["old", "", " ", "a\\nb", &"n".repeat(65)] {
            let text = format!("upstream name=\"{name}\" {{ endpoint \"10.20.0.1:80\" }}");
            assert!(parse(&text).is_err(), "{name:?}");
        }
        assert!(parse(&pool(&"n".repeat(64), 0, 1)).is_ok());
        assert!(parse(&format!("{}{}", pool("app", 0, 1), pool("app", 1, 1))).is_err());
        assert!(parse("upstream \"app\" { endpoint \"10.20.0.1:80\" }").is_err());
    }

    #[test]
    fn a_line_error_of_a_pool_names_only_the_pool() {
        // A child name is text of the file: it never lands in the error,
        // whatever its length or characters.
        let names = [
            "\"a\\nb\"".to_owned(),
            "\"a\\u{1}b\"".to_owned(),
            format!("\"{}\"", "n".repeat(100_000)),
        ];
        for name in names {
            for line in [format!("{name} \"10.20.0.1:80\""), format!("{name} {{ }}")] {
                let error = refusal(&format!("upstream name=\"app\" {{ {line} }}"));
                assert!(error.starts_with("the pool app "), "{error}");
                assert!(!error.chars().any(char::is_control), "{error:?}");
                assert!(error.len() < 100, "{}", error.len());
            }
        }
        // And the name of the pool is shown only when the file may keep it.
        for name in ["a\\nb", "a\\u{1}b", " ", ""] {
            let error = refusal(&format!(
                "upstream name=\"{name}\" {{ \"x\" \"10.20.0.1:80\" }}"
            ));
            assert!(error.starts_with("a pool "), "{error:?}");
            assert!(!error.chars().any(char::is_control), "{error:?}");
        }
        // A property is not a line of the block, and one with the name of a
        // line is not taken for it.
        for text in [
            "upstream name=\"app\" endpoints=1 { endpoint \"10.20.0.1:80\" }",
            "upstream name=\"app\" health=1 { }",
            "upstream name=\"app\" dns=\"app.internal\" { }",
            "upstream name=\"app\" tls=\"x\" { }",
            "upstream name=\"app\" \"a\\u{1}b\"=1 { }",
        ] {
            let error = refusal(text);
            assert!(error.starts_with("the pool app ") || error.starts_with("a pool "));
            assert!(
                !error.contains("endpoints") && !error.contains("health"),
                "{error}"
            );
            assert!(!error.chars().any(char::is_control), "{error:?}");
        }
        // A line that the block does take still works.
        assert!(parse("upstream name=\"app\" { endpoint \"10.20.0.1:80\" }").is_ok());
    }

    #[test]
    fn a_snapshot_takes_neither_a_pool_nor_the_address_of_an_endpoint() {
        let added = |name: &str, address: &str| Added {
            name: name.into(),
            address: address.parse().unwrap(),
            honeypot: false,
        };
        let check = |cfg: &Config, name: &str, address: &str| {
            let one = added(name, address);
            let trap = Added {
                honeypot: true,
                ..one.clone()
            };
            let (one, trap) = (cfg.check_upstreams(&[one]), cfg.check_upstreams(&[trap]));
            assert_eq!(one.is_ok(), trap.is_ok(), "{name} {address}");
            one.map_err(|error| error.to_string())
        };
        let networks = "upstream_network \"::ffff:10.20.0.0/112\"\n";
        let plain = parse(&format!("{networks}{}", pool("app", 0, 2))).unwrap();
        assert_eq!(check(&plain, "new", "10.20.0.9:80"), Ok(()));
        assert_eq!(check(&plain, "new", "10.20.0.1:81"), Ok(()));
        assert_eq!(check(&plain, "old", "10.20.0.9:80"), Ok(()));
        let pooled = Err("the upstream app is a pool of the process file".to_owned());
        assert_eq!(check(&plain, "app", "10.20.0.9:80"), pooled);
        let shared = Err("two upstreams share an address".to_owned());
        assert_eq!(check(&plain, "new", "10.20.0.2:80"), shared);
        assert_eq!(check(&plain, "new", "[::ffff:10.20.0.2]:80"), shared);
        // With `tls`, no name that reads like the pool and no port of the
        // host of an endpoint: the requests would leave in plain.
        let text = format!(
            "{networks}upstream name=\"app\" {{ endpoint \"10.20.0.1:443\"; endpoint \"10.20.0.2:443\"; tls {{ server-name \"a\" }} }}"
        );
        let tls = parse(&text).unwrap();
        assert_eq!(check(&tls, "new", "10.20.0.9:80"), Ok(()));
        for (name, address) in [
            ("app", "10.20.0.9:80"),
            ("APP", "10.20.0.9:80"),
            (" app ", "10.20.0.9:80"),
            ("new", "10.20.0.2:443"),
            ("new", "10.20.0.2:80"),
            ("new", "[::ffff:10.20.0.2]:80"),
        ] {
            assert_eq!(check(&tls, name, address), pooled, "{name:?} {address}");
        }
    }
}
