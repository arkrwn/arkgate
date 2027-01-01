//! Settings of the admin process, read once at start.

use crate::Result;
use arkgate_config::Format;
use arkgate_state::address;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::{
    collections::HashSet,
    fs,
    net::SocketAddr,
    path::{Path, PathBuf},
};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct Config {
    /// Accounts, versions, proposals, keys and the admin audit log.
    pub state: PathBuf,
    /// Directory that proxies read snapshots from.
    pub store: PathBuf,
    /// Where to put a copy of the public key, for proxies that cannot read
    /// `state`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key: Option<PathBuf>,
    /// File with the token that proxies on other hosts fetch snapshots
    /// with. Without it they cannot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_token: Option<PathBuf>,
    /// Directory of the files that a policy refers to, such as a CRS report.
    pub files: PathBuf,
    /// Policy that is published when the store is empty.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initial: Option<PathBuf>,
    pub bind: SocketAddr,
    /// Accept an unspecified bind address. Meant for a container whose port
    /// is published on a private address.
    #[serde(default)]
    pub any_address: bool,
    /// Extra names for the self-signed certificate.
    #[serde(default)]
    pub names: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<Tls>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oidc: Option<crate::oidc::Settings>,
    /// Optional weighted audit batches through the ClickHouse HTTP interface.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clickhouse: Option<crate::clickhouse::Settings>,
    /// How long the analytics keep requests.
    #[serde(default = "month")]
    pub history_days: u16,
    /// Webhooks may go to private addresses. Without it only addresses of
    /// the internet are receivers.
    #[serde(default)]
    pub webhook_private: bool,
    /// Networks whose addresses are receivers of webhooks, whatever kind
    /// of address they hold. The only way to a receiver on loopback.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub webhook_networks: Vec<WebhookNetwork>,
    /// The networks that an upstream in a proposal may be in. Without one,
    /// no proposal can carry upstreams. Each proxy has its own list too.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub upstream_networks: Vec<ipnet::IpNet>,
    /// Extra certificate authorities for the receivers of webhooks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webhook_ca: Option<PathBuf>,
    /// The proxies whose status the dashboard shows.
    #[serde(default)]
    pub proxies: Vec<Proxy>,
    /// Where a proxy stands on the earth, for the live attack map. A proxy
    /// without one is drawn at a hub at the edge of the map.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub proxy_places: Vec<ProxyPlace>,
    /// Experimental: more than one admin process may use `state`. All of them
    /// need this setting, on a file system with working file locks. See
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub shared_state: bool,
    /// Model judgment of requests. Experimental and off without it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub judgment: Option<crate::judgment::Settings>,
    /// Syslog destinations of events and of the audit log, at most four. The
    /// web UI only names them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub syslog: Vec<crate::syslog::Settings>,
}

fn month() -> u16 {
    31
}

/// A network whose addresses are receivers of webhooks, on every port or
/// on one. JSON and TOML write it as a text or, with a port, as a table.
#[derive(Clone, Debug, PartialEq)]
pub struct WebhookNetwork {
    pub network: ipnet::IpNet,
    /// The only port of a receiver in this network. Without it every port.
    pub port: Option<u16>,
}

/// Read by hand, so that a mistake is named and nothing of the entry is
/// repeated in the error.
impl<'de> Deserialize<'de> for WebhookNetwork {
    fn deserialize<D: serde::Deserializer<'de>>(from: D) -> std::result::Result<Self, D::Error> {
        const FORM: &str = "a webhook network is a text or a table with network and port";
        const NETWORK: &str =
            "a webhook network is an address with a prefix, as in \"127.0.0.1/32\"";
        const PORT: &str = "the port of a webhook network is a whole number from 1 to 65535";
        const KEYS: &str = "a webhook network has the keys network and port and no other";
        let wrong = |text: &'static str| <D::Error as serde::de::Error>::custom(text);
        let network = |value: &Value| {
            let text = value.as_str().ok_or(NETWORK)?;
            text.parse::<ipnet::IpNet>().map_err(|_| NETWORK)
        };
        match Value::deserialize(from)? {
            text @ Value::String(_) => Ok(network(&text).map_err(wrong)?.into()),
            Value::Object(mut fields) => {
                let named = fields.remove("network").ok_or_else(|| wrong(NETWORK))?;
                let port = match fields.remove("port") {
                    None => None,
                    Some(value) => {
                        let number = value.as_u64().and_then(|port| u16::try_from(port).ok());
                        Some(number.filter(|port| *port > 0).ok_or_else(|| wrong(PORT))?)
                    }
                };
                if !fields.is_empty() {
                    return Err(wrong(KEYS));
                }
                let network = network(&named).map_err(wrong)?;
                Ok(Self { network, port })
            }
            _ => Err(wrong(FORM)),
        }
    }
}

impl Serialize for WebhookNetwork {
    fn serialize<S: serde::Serializer>(&self, to: S) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let Some(port) = self.port else {
            return to.collect_str(&self.network);
        };
        let mut table = to.serialize_map(Some(2))?;
        table.serialize_entry("network", &self.network.to_string())?;
        table.serialize_entry("port", &port)?;
        table.end()
    }
}

impl From<ipnet::IpNet> for WebhookNetwork {
    fn from(network: ipnet::IpNet) -> Self {
        Self {
            network,
            port: None,
        }
    }
}

impl std::fmt::Display for WebhookNetwork {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.port {
            Some(port) => write!(out, "{} port={port}", self.network),
            None => write!(out, "{}", self.network),
        }
    }
}

/// A certificate supplied by the operator.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Tls {
    pub cert: PathBuf,
    pub key: PathBuf,
    /// Tells browsers to use HTTPS only for this host name, for a year. It
    /// binds every port of the name, so it is the operator's choice.
    #[serde(default)]
    pub hsts: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Proxy {
    pub name: String,
    /// The metrics listener of the proxy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metrics: Option<SocketAddr>,
    /// In place of `metrics`, a name and port to look up. Each address
    /// behind the name is a replica.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub find: Option<String>,
}

impl Proxy {
    pub(crate) fn is_valid(&self) -> bool {
        let place = match (&self.metrics, &self.find) {
            (Some(addr), None) => address::replica(addr.ip()) && addr.port() != 0,
            (None, Some(service)) => service.rsplit_once(':').is_some_and(|(host, port)| {
                let part = |c: char| c.is_ascii_alphanumeric() || ".-_".contains(c);
                !host.is_empty() && host.chars().all(part) && port.parse().is_ok_and(|p: u16| p > 0)
            }),
            _ => false,
        };
        place && !self.name.trim().is_empty()
    }
}

/// The place of one proxy of the fleet. A latitude and a longitude are
/// numbers in JSON and TOML and either a number or a text in KDL, which has
/// no fractions in a whole number entry.
#[derive(Clone, Debug, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ProxyPlace {
    /// The name of a `proxy` of the file.
    pub name: String,
    pub latitude: f64,
    pub longitude: f64,
    /// What the map calls the place. At most 48 characters.
    pub label: String,
}

/// Read by hand so that a mistake is named and the value is not repeated.
impl<'de> Deserialize<'de> for ProxyPlace {
    fn deserialize<D: serde::Deserializer<'de>>(from: D) -> std::result::Result<Self, D::Error> {
        const FORM: &str = "a proxy-place has name, latitude, longitude and label";
        const KEYS: &str =
            "a proxy-place has the keys name, latitude, longitude and label and no other";
        let wrong = |text: &'static str| <D::Error as serde::de::Error>::custom(text);
        let Value::Object(mut fields) = Value::deserialize(from)? else {
            return Err(wrong(FORM));
        };
        let degrees = |value: Option<Value>| -> Option<f64> {
            match value? {
                Value::Number(number) => number.as_f64(),
                Value::String(text) if text.len() <= 24 => text.trim().parse().ok(),
                _ => None,
            }
            .filter(|degrees| degrees.is_finite())
        };
        let text = |value: Option<Value>| match value {
            Some(Value::String(text)) => Some(text),
            _ => None,
        };
        let name = text(fields.remove("name")).ok_or_else(|| wrong(FORM))?;
        let latitude = degrees(fields.remove("latitude"));
        let longitude = degrees(fields.remove("longitude"));
        let label = text(fields.remove("label")).ok_or_else(|| wrong(FORM))?;
        if !fields.is_empty() {
            return Err(wrong(KEYS));
        }
        let (Some(latitude), Some(longitude)) = (latitude, longitude) else {
            return Err(wrong("a latitude and a longitude are numbers"));
        };
        Ok(Self {
            name,
            latitude,
            longitude,
            label,
        })
    }
}

impl ProxyPlace {
    /// The longest label of a place, in characters.
    pub const MAX_LABEL: usize = 48;

    fn is_valid(&self) -> bool {
        (-90.0..=90.0).contains(&self.latitude)
            && (-180.0..=180.0).contains(&self.longitude)
            && !self.label.trim().is_empty()
            && self.label.chars().count() <= Self::MAX_LABEL
            && !self.label.chars().any(char::is_control)
    }
}

fn kdl_config(text: &str) -> Result<Config> {
    let mut object = Map::new();
    let mut names = Vec::new();
    let mut proxies = Vec::new();
    let mut places = Vec::new();
    let mut maps = Vec::new();
    let mut networks = Vec::new();
    let mut receivers = Vec::new();
    let mut providers = Vec::new();
    let mut syslogs = Vec::new();
    for node in kdl::KdlDocument::parse_v2(text)?.nodes() {
        if node.ty().is_some() || node.children().is_some() {
            return Err("unexpected node type or children".into());
        }
        let name = node.name().value();
        let mut fields = Map::new();
        for entry in node.entries() {
            let value = match entry.value() {
                kdl::KdlValue::String(text) => Value::String(text.clone()),
                kdl::KdlValue::Bool(flag) => Value::Bool(*flag),
                kdl::KdlValue::Integer(number) => Value::from(i64::try_from(*number)?),
                _ => return Err("expected a string, a whole number or a boolean".into()),
            };
            let key = entry.name().map_or("", |v| v.value());
            if entry.ty().is_some() || fields.insert(key.into(), value).is_some() {
                return Err("unexpected annotation or repeated value".into());
            }
        }
        match name {
            "proxy" => proxies.push(Value::Object(fields)),
            "proxy-place" => places.push(Value::Object(fields)),
            "oidc-group" => maps.push(Value::Object(fields)),
            "judgment-provider" => providers.push(Value::Object(fields)),
            "syslog" => syslogs.push(Value::Object(fields)),
            "tls" | "oidc" | "clickhouse" | "judgment" if !object.contains_key(name) => {
                object.insert(name.into(), Value::Object(fields));
            }
            "webhook-network" if fields.len() == 2 && fields.contains_key("port") => {
                let network = fields.remove("").ok_or("expected a positional value")?;
                fields.insert("network".into(), network);
                receivers.push(Value::Object(fields));
            }
            _ if fields.len() == 1 => {
                let value = fields.remove("").ok_or("expected a positional value")?;
                if name == "name" {
                    names.push(value);
                } else if name == "upstream-network" {
                    networks.push(value);
                } else if name == "webhook-network" {
                    receivers.push(value);
                } else if object.insert(name.into(), value).is_some() {
                    return Err("repeated setting".into());
                }
            }
            _ => return Err("invalid admin configuration".into()),
        }
    }
    if !maps.is_empty() {
        let oidc = object.get_mut("oidc").and_then(Value::as_object_mut);
        let oidc = oidc.ok_or("oidc-group needs the oidc setting")?;
        oidc.insert("groups".into(), Value::Array(maps));
    }
    if !providers.is_empty() {
        let judgment = object.get_mut("judgment").and_then(Value::as_object_mut);
        let judgment = judgment.ok_or("judgment-provider needs the judgment setting")?;
        judgment.insert("providers".into(), Value::Array(providers));
    }
    if !syslogs.is_empty() {
        object.insert("syslog".into(), Value::Array(syslogs));
    }
    if !receivers.is_empty() {
        object.insert("webhook-networks".into(), Value::Array(receivers));
    }
    object.insert("upstream-networks".into(), Value::Array(networks));
    object.insert("names".into(), Value::Array(names));
    object.insert("proxies".into(), Value::Array(proxies));
    if !places.is_empty() {
        object.insert("proxy-places".into(), Value::Array(places));
    }
    Ok(serde_json::from_value(Value::Object(object))?)
}

impl Config {
    /// The sockets that this admin server uses itself: where it listens, and the
    /// metrics of the proxies that the file names by address.
    pub fn used(&self) -> Vec<std::net::SocketAddr> {
        let metrics = self.proxies.iter().filter_map(|proxy| proxy.metrics);
        metrics.chain([self.bind]).collect()
    }

    pub fn load(path: &Path) -> Result<Self> {
        let extension = path.extension().and_then(|v| v.to_str());
        let format = Format::from_extension(extension.ok_or("missing extension")?)?;
        let mut config = Self::parse(format, &fs::read_to_string(path)?)?;
        let base = path.parent().ok_or("missing base directory")?;
        let paths = [&mut config.state, &mut config.store, &mut config.files];
        let tls = config
            .tls
            .iter_mut()
            .flat_map(|t| [&mut t.cert, &mut t.key]);
        for path in paths
            .into_iter()
            .chain(&mut config.initial)
            .chain(&mut config.public_key)
            .chain(&mut config.snapshot_token)
            .chain(&mut config.webhook_ca)
            .chain(
                config
                    .oidc
                    .iter_mut()
                    .flat_map(|c| [&mut c.ca, &mut c.secret]),
            )
            .chain(tls)
        {
            *path = base.join(&*path);
        }
        if let Some(judgment) = &mut config.judgment {
            for provider in &mut judgment.providers {
                provider.key_file = base.join(&provider.key_file);
            }
        }
        crate::syslog::rebase(&mut config.syslog, base);
        if let Some(clickhouse) = &mut config.clickhouse {
            clickhouse.password_file = base.join(&clickhouse.password_file);
            if let Some(ca) = &mut clickhouse.ca {
                *ca = base.join(&*ca);
            }
        }
        Ok(config)
    }

    pub fn parse(format: Format, text: &str) -> Result<Self> {
        let config: Self = match format {
            Format::Kdl => kdl_config(text)?,
            Format::Json => serde_json::from_str(text)?,
            Format::Toml => toml::from_str(text)?,
        };
        let empty = |path: &PathBuf| path.as_os_str().is_empty();
        if [&config.state, &config.store, &config.files]
            .into_iter()
            .any(empty)
        {
            return Err("state, store and files must name directories".into());
        }
        if config.state == config.store {
            return Err("state holds private keys and cannot be the store".into());
        }
        let ip = config.bind.ip();
        if config.bind.port() == 0
            || !(address::internal(ip) || (config.any_address && ip.is_unspecified()))
        {
            return Err("the admin listener needs a loopback or private address".into());
        }
        if config.upstream_networks.len() > 64 {
            return Err("at most 64 upstream networks".into());
        }
        if config.webhook_networks.len() > 64 {
            return Err("at most 64 webhook networks".into());
        }
        for one in &config.webhook_networks {
            if one.network.trunc() != one.network {
                return Err(format!(
                    "the webhook network {} has bits after its prefix, write {}",
                    one.network,
                    one.network.trunc()
                )
                .into());
            }
            if one.port == Some(0) {
                return Err("the port of a webhook network is between 1 and 65535".into());
            }
        }
        // The entries add up, so one that another entry already covers
        // changes nothing and is a mistake of the file.
        for (at, one) in config.webhook_networks.iter().enumerate() {
            if config.webhook_networks[..at].contains(one) {
                return Err(format!("the webhook network {one} is written twice").into());
            }
            let covers = |open: &&WebhookNetwork| {
                open.port.is_none() && one.port.is_some() && open.network.contains(&one.network)
            };
            if let Some(open) = config.webhook_networks.iter().find(covers) {
                return Err(format!(
                    "the webhook network {one} lies inside {open}, which allows every port"
                )
                .into());
            }
        }
        if let Some(judgment) = &config.judgment {
            judgment.validate()?;
        }
        if config.syslog.len() > crate::syslog::MAX_SYSLOG {
            return Err("at most 4 syslog destinations".into());
        }
        for (at, one) in config.syslog.iter().enumerate() {
            one.validate()?;
            if config.syslog[..at]
                .iter()
                .any(|before| before.name == one.name)
            {
                return Err("a syslog name is used twice".into());
            }
        }
        if !(1..=366).contains(&config.history_days) {
            return Err("history-days must be between 1 and 366".into());
        }
        let mut names = HashSet::new();
        for proxy in &config.proxies {
            if !proxy.is_valid() || !names.insert(&proxy.name) {
                return Err("invalid or repeated proxy".into());
            }
        }
        let mut placed = HashSet::new();
        for place in &config.proxy_places {
            let known = config.proxies.iter().any(|proxy| proxy.name == place.name);
            if !known || !place.is_valid() || !placed.insert(&place.name) {
                return Err(
                    "a proxy-place names a proxy of the file once, with a latitude from -90 to 90, a longitude from -180 to 180 and a label of 1 to 48 characters"
                        .into(),
                );
            }
        }
        if let Some(clickhouse) = &config.clickhouse {
            clickhouse.validate()?;
        }
        Ok(config)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The list of webhook networks in JSON or TOML, around a file that is
    /// valid without it.
    fn listed(format: Format, list: &str) -> Result<Vec<String>> {
        let text = match format {
            Format::Json => format!(
                r#"{{"state":"a","store":"b","files":"c","bind":"127.0.0.1:443","webhook-networks":{list}}}"#
            ),
            _ => format!(
                "state = \"a\"\nstore = \"b\"\nfiles = \"c\"\nbind = \"127.0.0.1:443\"\nwebhook-networks = {list}\n"
            ),
        };
        let config = Config::parse(format, &text)?;
        Ok(config
            .webhook_networks
            .iter()
            .map(|n| n.to_string())
            .collect())
    }

    fn webhook_networks_are_strict_in_every_format() {
        let kdl = |lines: &str| -> Result<Vec<String>> {
            let config = Config::parse(Format::Kdl, &format!("{KDL}{lines}\n"))?;
            let shown = |n: &WebhookNetwork| n.to_string();
            Ok(config.webhook_networks.iter().skip(2).map(shown).collect())
        };
        // A port for the receivers of a network, in each format.
        assert_eq!(
            kdl("webhook-network \"192.0.2.1/32\" port=8443\nwebhook-network \"::1/128\"").unwrap(),
            ["192.0.2.1/32 port=8443", "::1/128"]
        );
        for format in [Format::Json, Format::Toml] {
            let table = match format {
                Format::Json => {
                    r#"["10.9.0.0/16", {"network":"127.0.0.1/32","port":8443}, {"network":"::1/128"}]"#
                }
                _ => r#"["10.9.0.0/16", {network="127.0.0.1/32",port=8443}, {network="::1/128"}]"#,
            };
            assert_eq!(
                listed(format, table).unwrap(),
                ["10.9.0.0/16", "127.0.0.1/32 port=8443", "::1/128"]
            );
            // What is written is read again.
            let config = Config::parse(
                Format::Kdl,
                &format!("{KDL}webhook-network \"192.0.2.1/32\" port=8443\n"),
            )
            .unwrap();
            let json = serde_json::to_string(&config).unwrap();
            assert_eq!(Config::parse(Format::Json, &json).unwrap(), config);
            // At most 64 networks.
            let many = |count: usize| {
                let all: Vec<String> = (0..count).map(|n| format!("\"10.{n}.0.0/16\"")).collect();
                format!("[{}]", all.join(","))
            };
            assert_eq!(listed(format, &many(64)).unwrap().len(), 64);
            assert!(listed(format, &many(65)).is_err());
            // A network is written without bits after its prefix, and a
            // port is a number from 1 to 65535.
            for bad in [
                r#"["127.0.0.5/8"]"#,
                r#"["10.0.0.1/24"]"#,
                r#"["fd00::1/64"]"#,
                r#"["127.0.0.1"]"#,
                r#"[{"network":"127.0.0.5/8"}]"#,
                r#"[{"network":"127.0.0.1/32","port":0}]"#,
                r#"[{"network":"127.0.0.1/32","port":65536}]"#,
                r#"[{"network":"127.0.0.1/32","port":"8443"}]"#,
                r#"[{"network":"127.0.0.1/32","ports":[8443]}]"#,
                r#"[{"port":8443}]"#,
                // Entries that another entry makes pointless.
                r#"["10.9.0.0/16", "10.9.0.0/16"]"#,
                r#"[{"network":"127.0.0.1/32","port":8443}, {"network":"127.0.0.1/32","port":8443}]"#,
                r#"["127.0.0.0/8", {"network":"127.0.0.1/32","port":8443}]"#,
                r#"[{"network":"127.0.0.0/8","port":8443}, "127.0.0.0/8"]"#,
                r#"[{"network":"fd00::/64","port":8443}, "fd00::/8"]"#,
            ] {
                let bad = match format {
                    Format::Json => bad.to_owned(),
                    _ => bad
                        .replace("\":", "\"=")
                        .replace("{\"", "{")
                        .replace(",\"", ",")
                        .replace("\"=", "="),
                };
                assert!(listed(format, &bad).is_err(), "{bad}");
            }
        }
        // A mistake is named, in the words of the file and without the
        // text of the entry.
        for (bad, named) in [
            (
                r#"[{"network":"127.0.0.1/32","port":65536}]"#,
                "whole number from 1 to 65535",
            ),
            (
                r#"[{"network":"127.0.0.1/32","port":0}]"#,
                "whole number from 1 to 65535",
            ),
            (
                r#"[{"network":"127.0.0.1/32","port":-1}]"#,
                "whole number from 1 to 65535",
            ),
            (
                r#"[{"network":"127.0.0.1/32","port":8443.5}]"#,
                "whole number from 1 to 65535",
            ),
            (
                r#"[{"network":"127.0.0.1/32","port":"p8443"}]"#,
                "whole number from 1 to 65535",
            ),
            (
                r#"[{"network":"127.0.0.1/32","port":[8443]}]"#,
                "whole number from 1 to 65535",
            ),
            (
                r#"[{"network":"127.0.0.1/32","secret-key":1}]"#,
                "the keys network and port",
            ),
            (r#"["127.0.0.1"]"#, "an address with a prefix"),
            (r#"["secret-text"]"#, "an address with a prefix"),
            (r#"[{"network":"127.0.0.1"}]"#, "an address with a prefix"),
            (r#"[{"network":7}]"#, "an address with a prefix"),
            (r#"[{"port":8443}]"#, "an address with a prefix"),
            (r#"[7]"#, "a text or a table"),
            (r#"[["127.0.0.1/32"]]"#, "a text or a table"),
        ] {
            for format in [Format::Json, Format::Toml] {
                let text = match format {
                    Format::Json => bad.to_owned(),
                    _ => bad.replace("\":", "\"="),
                };
                let error = listed(format, &text).unwrap_err().to_string();
                assert!(error.contains(named), "{text}: {error}");
                assert!(!error.contains("untagged"), "{text}: {error}");
                if format == Format::Json {
                    assert!(
                        !error.contains("secret") && !error.contains("p8443"),
                        "{error}"
                    );
                }
            }
        }
        // JSON has a value for nothing, and it is not a port.
        let null = listed(Format::Json, r#"[{"network":"127.0.0.1/32","port":null}]"#);
        assert!(
            null.unwrap_err()
                .to_string()
                .contains("whole number from 1 to 65535")
        );
        let twice = listed(Format::Json, r#"["10.9.0.0/16", "10.9.0.0/16"]"#);
        assert!(
            twice
                .unwrap_err()
                .to_string()
                .contains("10.9.0.0/16 is written twice")
        );
        let inside = listed(
            Format::Json,
            r#"["127.0.0.0/8", {"network":"127.0.0.1/32","port":8443}]"#,
        );
        let inside = inside.unwrap_err().to_string();
        assert!(
            inside.contains("127.0.0.1/32 port=8443 lies inside 127.0.0.0/8"),
            "{inside}"
        );
        // Two ports of one network, and a port beside another network.
        let two = r#"[{"network":"127.0.0.1/32","port":8443}, {"network":"127.0.0.1/32","port":8444}, "10.9.0.0/16", {"network":"10.8.0.0/16","port":1}]"#;
        assert_eq!(listed(Format::Json, two).unwrap().len(), 4);
        for bad in [
            "webhook-network \"192.0.2.1/32\" port=8443\nwebhook-network \"192.0.2.1/32\" port=8443",
            "webhook-network \"192.0.2.1/32\" port=8443\nwebhook-network \"192.0.2.0/24\"",
            "webhook-network \"10.9.0.0/16\"",
            "webhook-network \"192.0.2.1/32\" port=#null",
            "webhook-network \"127.0.0.5/8\"",
            "webhook-network \"192.0.2.1/32\" port=0",
            "webhook-network \"192.0.2.1/32\" port=65536",
            "webhook-network \"192.0.2.1/32\" port=\"8443\"",
            "webhook-network \"192.0.2.1/32\" port=8443 port=8444",
            "webhook-network \"192.0.2.1/32\" ports=8443",
            "webhook-network port=8443",
        ] {
            assert!(kdl(bad).is_err(), "{bad}");
        }
        // The limit holds for the networks of upstreams as well.
        let many: Vec<String> = (0..65).map(|n| format!("\"10.{n}.0.0/16\"")).collect();
        let text = format!(
            r#"{{"state":"a","store":"b","files":"c","bind":"127.0.0.1:443","upstream-networks":[{}]}}"#,
            many.join(",")
        );
        assert!(Config::parse(Format::Json, &text).is_err());
    }

    const KDL: &str = r#"state "admin"
store "store"
files "policy"
initial "policy/policy.kdl"
public-key "trust/signing.pub"
snapshot-token "token"
history-days 7
webhook-private #true
webhook-network "127.0.0.0/8"
webhook-network "10.9.0.0/16"
webhook-ca "trust/hooks.pem"
bind "127.0.0.1:443"
name "waf.example.com"
tls cert="tls.crt" key="tls.key" hsts=#true
proxy name="a" metrics="127.0.0.1:9090"
proxy name="b" metrics="127.0.0.1:9091"
proxy name="pod" find="arkgate-metrics.waf.svc:9090"
"#;

    #[test]
    fn a_proxy_place_is_checked_in_every_format() {
        let place = |line: &str| Config::parse(Format::Kdl, &format!("{KDL}{line}\n"));
        let good = place(
            "proxy-place name=\"a\" latitude=\"1.29\" longitude=\"103.85\" label=\"Singapore\"",
        )
        .unwrap();
        assert_eq!(good.proxy_places[0].latitude, 1.29);
        // A whole number works too, and the formats agree.
        let whole =
            place("proxy-place name=\"b\" latitude=-6 longitude=\"106.8\" label=\"Jakarta\"")
                .unwrap();
        assert_eq!(whole.proxy_places[0].latitude, -6.0);
        let json = serde_json::to_string(&good).unwrap();
        assert_eq!(good, Config::parse(Format::Json, &json).unwrap());
        let toml = toml::to_string(&good).unwrap();
        assert_eq!(good, Config::parse(Format::Toml, &toml).unwrap());
        let long = "x".repeat(49);
        for bad in [
            "proxy-place name=\"a\" latitude=\"91\" longitude=\"0\" label=\"x\"".to_owned(),
            "proxy-place name=\"a\" latitude=\"0\" longitude=\"181\" label=\"x\"".to_owned(),
            "proxy-place name=\"a\" latitude=\"NaN\" longitude=\"0\" label=\"x\"".to_owned(),
            "proxy-place name=\"a\" latitude=\"inf\" longitude=\"0\" label=\"x\"".to_owned(),
            "proxy-place name=\"a\" latitude=\"north\" longitude=\"0\" label=\"x\"".to_owned(),
            "proxy-place name=\"nobody\" latitude=\"0\" longitude=\"0\" label=\"x\"".to_owned(),
            "proxy-place name=\"a\" latitude=\"0\" longitude=\"0\" label=\"\"".to_owned(),
            "proxy-place name=\"a\" latitude=\"0\" longitude=\"0\"".to_owned(),
            "proxy-place name=\"a\" latitude=\"0\" longitude=\"0\" label=\"x\" extra=\"1\"".to_owned(),
            format!("proxy-place name=\"a\" latitude=\"0\" longitude=\"0\" label=\"{long}\""),
            "proxy-place name=\"a\" latitude=\"0\" longitude=\"0\" label=\"a\\u{7}b\"".to_owned(),
            "proxy-place name=\"a\" latitude=\"0\" longitude=\"0\" label=\"x\"\nproxy-place name=\"a\" latitude=\"1\" longitude=\"1\" label=\"y\"".to_owned(),
        ] {
            assert!(place(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn formats_agree_and_paths_are_relative_to_the_file() {
        let config = Config::parse(Format::Kdl, KDL).unwrap();
        assert!(config.tls.as_ref().unwrap().hsts);
        let receivers: Vec<String> = config
            .webhook_networks
            .iter()
            .map(|n| n.to_string())
            .collect();
        assert_eq!(receivers, ["127.0.0.0/8", "10.9.0.0/16"]);
        let used: Vec<String> = config.used().iter().map(|s| s.to_string()).collect();
        assert_eq!(used, ["127.0.0.1:9090", "127.0.0.1:9091", "127.0.0.1:443"]);
        let many: String = (0..65)
            .map(|n| format!("webhook-network \"10.{n}.0.0/16\"\n"))
            .collect();
        assert!(Config::parse(Format::Kdl, &format!("{KDL}{many}")).is_err());
        assert!(Config::parse(Format::Kdl, &format!("{KDL}webhook-network \"ten\"\n")).is_err());
        webhook_networks_are_strict_in_every_format();
        let plain = KDL.replace(" hsts=#true", "");
        assert!(
            !Config::parse(Format::Kdl, &plain)
                .unwrap()
                .tls
                .unwrap()
                .hsts
        );
        let json = serde_json::to_string(&config).unwrap();
        let toml = toml::to_string(&config).unwrap();
        assert_eq!(config, Config::parse(Format::Json, &json).unwrap());
        assert_eq!(config, Config::parse(Format::Toml, &toml).unwrap());
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("admin.kdl"), KDL).unwrap();
        let loaded = Config::load(&dir.path().join("admin.kdl")).unwrap();
        assert_eq!(loaded.state, dir.path().join("admin"));
        assert_eq!(loaded.tls.unwrap().key, dir.path().join("tls.key"));
        assert_eq!(
            loaded.initial.unwrap(),
            dir.path().join("policy/policy.kdl")
        );
    }

    #[test]
    fn oidc_groups_are_read_and_never_give_the_power_over_accounts() {
        let node = r#"oidc issuer="https://id.example" authorize="https://id.example/start" token="https://id.example/token" jwks="https://id.example/keys" client-id="app" secret="secret" ca="ca" redirect="https://admin.example/oidc/callback" claim="groups""#;
        let map =
            |claim: &str, group: &str| format!("oidc-group claim=\"{claim}\" group=\"{group}\"\n");
        let parse = |maps: &str| Config::parse(Format::Kdl, &format!("{KDL}{node}\n{maps}"));
        let both = map("sec-oncall", "oncall") + &map("sec-leads", "approver");
        let read = parse(&both).unwrap().oidc.unwrap().groups;
        assert_eq!(read.len(), 2);
        assert_eq!(
            (read[0].claim.as_str(), read[0].group.as_str()),
            ("sec-oncall", "oncall")
        );
        assert!(parse("").unwrap().oidc.unwrap().groups.is_empty());
        for (claim, group) in [
            ("sec-admins", "admin"),
            ("", "oncall"),
            ("sec", "On Call"),
            ("sec", ""),
        ] {
            assert!(parse(&map(claim, group)).is_err(), "{claim} {group}");
        }
        assert!(parse(&(map("sec", "oncall") + "oidc-group claim=\"sec\"\n")).is_err());
        // Without the provider a mapping has nothing to map.
        assert!(Config::parse(Format::Kdl, &format!("{KDL}{}", map("sec", "oncall"))).is_err());
        let json = r#"{"state":"a","store":"s","files":"f","bind":"127.0.0.1:443","oidc":{"issuer":"i","authorize":"a","token":"t","jwks":"j","client-id":"c","secret":"s","ca":"c","redirect":"r","claim":"g","groups":[{"claim":"sec","group":"admin"}]}}"#;
        assert!(Config::parse(Format::Json, json).is_err());
    }

    #[test]
    fn oidc_scope_defaults_to_openid_and_requires_the_exact_word() {
        let node = r#"oidc issuer="https://id.example" authorize="https://id.example/start" token="https://id.example/token" jwks="https://id.example/keys" client-id="app" secret="secret" ca="ca" redirect="https://admin.example/oidc/callback" claim="groups""#;
        let parse = |extra: &str| Config::parse(Format::Kdl, &format!("{KDL}{node}{extra}\n"));
        assert_eq!(parse("").unwrap().oidc.unwrap().scope, "openid");
        assert_eq!(
            parse(" scope=\"email openid groups\"")
                .unwrap()
                .oidc
                .unwrap()
                .scope,
            "email openid groups"
        );
        for invalid in [
            "",
            "email groups",
            "openid-other",
            "OPENID",
            "openid  email",
        ] {
            assert!(parse(&format!(" scope=\"{invalid}\"")).is_err());
        }
    }

    #[test]
    fn public_addresses_and_mistakes_are_rejected() {
        for text in [
            KDL.replace("127.0.0.1:443", "0.0.0.0:443"),
            KDL.replace("127.0.0.1:443", "192.0.2.1:443"),
            KDL.replace("127.0.0.1:443", "192.0.2.1:443") + "any-address #true\n",
            KDL.replace("store \"store\"", "store \"admin\""),
            KDL.replace("name=\"b\"", "name=\"a\""),
            KDL.replace("127.0.0.1:9091", "192.0.2.1:9091"),
            KDL.replace("find=", "metrics=\"127.0.0.1:1\" find="),
            KDL.replace("waf.svc:9090", "waf.svc"),
            KDL.replace("waf.svc:9090", "waf.svc:0"),
            KDL.replace("arkgate-metrics", "http://arkgate"),
            KDL.to_owned() + "proxy name=\"c\"\n",
            KDL.replace(" key=\"tls.key\"", ""),
            KDL.replace("history-days 7", "history-days 0"),
            KDL.replace("history-days 7", "history-days 367"),
            KDL.replace("history-days 7", "history-days \"7\""),
            KDL.to_owned() + "surprise \"x\"\n",
            KDL.to_owned() + "bind \"127.0.0.1:444\"\n",
        ] {
            assert!(Config::parse(Format::Kdl, &text).is_err(), "{text}");
        }
        let container = KDL.replace("127.0.0.1:443", "0.0.0.0:443") + "any-address #true\n";
        assert!(Config::parse(Format::Kdl, &container).is_ok());
    }
}
