//! The lines of a pool that tune it, see ADR 0052: where its endpoints
//! come from, probes, outliers, the breaker, retries and limits. This
//! module holds their values, defaults and ranges. `limit` and `outlier`
//! are served. Nothing acts on the other lines yet, and `Config::unserved`
//! keeps a proxy from starting with one. A pool with `endpoint` lines and no
//! unserved line is served.
use super::model::Pool;
use crate::snapshot::Result;
use serde::{Deserialize, Serialize};
use std::ops::RangeInclusive;

/// Most pools of one process that ask a resolver.
pub const MAX_DNS_POOLS: usize = 16;
/// The statuses that can count as a failure or be retried.
const STATUSES: [u16; 3] = [502, 503, 504];
/// The methods that `retry-method` can add.
const METHODS: [&str; 2] = ["PUT", "DELETE"];

/// `dns "name" port=8080`: the endpoints are the addresses of one name.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default, rename_all = "kebab-case", deny_unknown_fields)]
pub struct Dns {
    /// A host name. A dot at its end is allowed.
    pub name: String,
    pub port: u16,
    /// Seconds between two questions, 5 to 300.
    pub refresh: u32,
    /// Seconds that the last good answer is kept, 0 to 3600.
    pub keep: u32,
    /// Most addresses of one answer, 1 to 32.
    pub max: u32,
}

/// `health path="/healthz" host="app.internal"`: the probe of an endpoint.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default, rename_all = "kebab-case", deny_unknown_fields)]
pub struct Health {
    pub path: String,
    pub host: String,
    /// Seconds between two probes of one endpoint, 1 to 300.
    pub interval: u32,
    /// Seconds for connect and answer head together, 1 to `interval`.
    pub timeout: u32,
    /// Failures in a row that take an endpoint out, 1 to 10.
    pub fail: u32,
    /// Successes in a row that bring it back, 1 to 10.
    pub pass: u32,
}

/// `outlier`: when one endpoint is left out for a time.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default, rename_all = "kebab-case", deny_unknown_fields)]
pub struct Outlier {
    /// Failures in a row, 1 to 100.
    pub failures: u32,
    /// Seconds of the first ejection, 1 to 3600.
    pub eject: u32,
    /// Most seconds of one ejection, `eject` to 3600.
    pub max_eject: u32,
    /// Most percent of a pool that is ejected, 1 to 100.
    pub max_share: u32,
    /// Whether a read timeout counts.
    pub timeouts: bool,
}

/// `breaker`: when the pool as a whole gets no request for a time.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default, rename_all = "kebab-case", deny_unknown_fields)]
pub struct Breaker {
    /// Seconds of the window, 1 to 300.
    pub window: u32,
    /// Fewest attempts in the window, 1 to 65536.
    pub min_requests: u32,
    /// Percent of them that failed, 1 to 100.
    pub failures: u32,
    /// Seconds that it stays open first, 1 to 300.
    pub open: u32,
    /// Most seconds that it stays open, `open` to 3600.
    pub max_open: u32,
}

/// `retry`: when a request is tried again at another endpoint.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default, rename_all = "kebab-case", deny_unknown_fields)]
pub struct Retry {
    /// Tries of one request, 2 or 3.
    pub attempts: u32,
    /// Hundredths of a token that a first attempt adds, 1 to 50.
    pub budget: u32,
    /// Seconds after the first attempt in which a retry may start, 1 to 60.
    pub within: u32,
    /// Whether a read timeout is retried.
    pub timeouts: bool,
}

/// `limit`: the most requests in progress.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default, rename_all = "kebab-case", deny_unknown_fields)]
pub struct Limit {
    /// For the pool as a whole, 1 to 2097152. Without it the sum of its
    /// endpoints.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub requests: Option<u32>,
    /// For one endpoint, 1 to 65536.
    pub endpoint_requests: u32,
}

/// `on-no-healthy`: what a pool does when every probe fails.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum NoHealthy {
    /// Answer 503.
    Refuse,
    /// Use every endpoint that the outlier detection allows.
    UseAll,
}

impl Default for Dns {
    fn default() -> Self {
        Self {
            name: String::new(),
            port: 0,
            refresh: 30,
            keep: 600,
            max: 16,
        }
    }
}

impl Default for Health {
    fn default() -> Self {
        Self {
            path: String::new(),
            host: String::new(),
            interval: 10,
            timeout: 2,
            fail: 3,
            pass: 2,
        }
    }
}

impl Default for Outlier {
    fn default() -> Self {
        Self {
            failures: 5,
            eject: 30,
            max_eject: 300,
            max_share: 50,
            timeouts: false,
        }
    }
}

impl Default for Breaker {
    fn default() -> Self {
        Self {
            window: 10,
            min_requests: 20,
            failures: 50,
            open: 5,
            max_open: 60,
        }
    }
}

impl Default for Retry {
    fn default() -> Self {
        Self {
            attempts: 2,
            budget: 10,
            within: 5,
            timeouts: false,
        }
    }
}

impl Default for Limit {
    fn default() -> Self {
        Self {
            requests: None,
            endpoint_requests: 1024,
        }
    }
}

/// Refuses a value outside its range, with the name of the setting.
fn within(what: &str, value: u32, range: RangeInclusive<u32>) -> Result<()> {
    if range.contains(&value) {
        return Ok(());
    }
    Err(format!("{what} is {} to {}", range.start(), range.end()).into())
}

/// Refuses a list with a repeated value or one outside `allowed`.
fn chosen<T: PartialEq>(what: &str, list: &[T], allowed: &[T]) -> Result<()> {
    let once = |(at, v): (usize, &T)| allowed.contains(v) && !list.iter().take(at).any(|w| w == v);
    if list.len() <= allowed.len() && list.iter().enumerate().all(once) {
        return Ok(());
    }
    Err(format!("{what} has a value that it cannot take, or one twice").into())
}

/// Visible ASCII without a space: what goes into a probe as it is.
fn visible(text: &str) -> bool {
    text.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

impl Dns {
    fn check(&mut self) -> Result<()> {
        // The name of a resolver question, never an address.
        self.name.make_ascii_lowercase();
        let host = self.name.strip_suffix('.').unwrap_or(&self.name);
        if !crate::config::server_name(host) {
            return Err("dns takes a host name of at most 253 bytes, not an address".into());
        }
        if self.port == 0 {
            return Err("dns needs a port".into());
        }
        within("refresh of dns", self.refresh, 5..=300)?;
        within("keep of dns", self.keep, 0..=3600)?;
        within("max of dns", self.max, 1..=32)
    }
}

impl Health {
    fn check(&self) -> Result<()> {
        let path = &self.path;
        if !path.starts_with('/') || path.len() > 256 || !visible(path) || path.contains('#') {
            return Err("the path of health starts with / and is at most 256 visible bytes".into());
        }
        if !(1..=253).contains(&self.host.len()) || !visible(&self.host) {
            return Err("the host of health is 1 to 253 visible bytes".into());
        }
        within("interval of health", self.interval, 1..=300)?;
        within("timeout of health", self.timeout, 1..=self.interval)?;
        within("fail of health", self.fail, 1..=10)?;
        within("pass of health", self.pass, 1..=10)
    }
}

impl Pool {
    /// Checks the source and the tuning lines of a pool.
    pub(crate) fn tune(&mut self) -> Result<()> {
        if self.endpoints.is_empty() == self.dns.is_none() {
            let name = &self.name;
            return Err(format!("the pool {name} needs endpoint lines or one dns line").into());
        }
        if let Some(dns) = &mut self.dns {
            dns.check()?;
        }
        if let Some(health) = &self.health {
            health.check()?;
        } else if self.on_no_healthy.is_some() {
            return Err("on-no-healthy needs a health line".into());
        }
        if let Some(o) = &self.outlier {
            within("failures of outlier", o.failures, 1..=100)?;
            within("eject of outlier", o.eject, 1..=3600)?;
            within("max-eject of outlier", o.max_eject, o.eject..=3600)?;
            within("max-share of outlier", o.max_share, 1..=100)?;
        } else if !self.outlier_status.is_empty() {
            return Err("outlier-status needs an outlier line".into());
        }
        chosen("outlier-status", &self.outlier_status, &STATUSES)?;
        if let Some(b) = &self.breaker {
            within("window of breaker", b.window, 1..=300)?;
            within("min-requests of breaker", b.min_requests, 1..=65536)?;
            within("failures of breaker", b.failures, 1..=100)?;
            within("open of breaker", b.open, 1..=300)?;
            within("max-open of breaker", b.max_open, b.open..=3600)?;
        }
        if let Some(r) = &self.retry {
            within("attempts of retry", r.attempts, 2..=3)?;
            within("budget of retry", r.budget, 1..=50)?;
            within("within of retry", r.within, 1..=60)?;
        } else if !self.retry_status.is_empty() || !self.retry_method.is_empty() {
            return Err("retry-status and retry-method need a retry line".into());
        }
        chosen("retry-status", &self.retry_status, &STATUSES)?;
        let methods: Vec<&str> = self.retry_method.iter().map(String::as_str).collect();
        chosen("retry-method", &methods, &METHODS)?;
        if let Some(l) = &self.limit {
            within("requests of limit", l.requests.unwrap_or(1), 1..=2_097_152)?;
            within("endpoint-requests of limit", l.endpoint_requests, 1..=65536)?;
        }
        Ok(())
    }

    /// The first thing that this pool asks for and that nothing does yet.
    pub(crate) fn unserved(&self) -> Option<&'static str> {
        let lines = [
            (self.dns.is_some(), "a dns line"),
            (self.health.is_some(), "a health line"),
            (self.breaker.is_some(), "a breaker line"),
            (self.retry.is_some(), "a retry line"),
        ];
        lines.iter().find(|(set, _)| *set).map(|(_, line)| *line)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        config::Config,
        upstream::model::tests::{parse, pool, refusal},
    };
    use arkgate_config::Format;

    /// A pool `app` of one endpoint with more lines.
    fn with(lines: &str) -> String {
        format!("upstream name=\"app\" {{ endpoint \"10.20.0.1:80\"; {lines} }}")
    }

    fn tuned(lines: &str) -> Pool {
        let mut cfg = parse(&with(lines)).unwrap_or_else(|error| panic!("{lines}: {error}"));
        cfg.pools.remove(0)
    }

    const HEALTH: &str = "health path=\"/healthz\" host=\"app.internal\"";

    #[test]
    fn every_line_has_the_defaults_of_the_record() {
        let all = format!("{HEALTH}; outlier; breaker; retry; limit");
        let pool = tuned(&all);
        let health = pool.health.unwrap();
        let (i, t, f, p) = (health.interval, health.timeout, health.fail, health.pass);
        assert_eq!((i, t, f, p), (10, 2, 3, 2));
        let o = pool.outlier.unwrap();
        let outlier = (o.failures, o.eject, o.max_eject, o.max_share, o.timeouts);
        assert_eq!(outlier, (5, 30, 300, 50, false));
        let b = pool.breaker.unwrap();
        let breaker = (b.window, b.min_requests, b.failures, b.open, b.max_open);
        assert_eq!(breaker, (10, 20, 50, 5, 60));
        let r = pool.retry.unwrap();
        assert_eq!(
            (r.attempts, r.budget, r.within, r.timeouts),
            (2, 10, 5, false)
        );
        let limit = pool.limit.unwrap();
        assert_eq!((limit.requests, limit.endpoint_requests), (None, 1024));
        assert_eq!(pool.on_no_healthy, None);
        let dns = "upstream name=\"app\" { dns \"App.Prod.svc.cluster.local.\" port=8080 }";
        let dns = parse(dns).unwrap().pools.remove(0).dns.unwrap();
        assert_eq!(dns.name, "app.prod.svc.cluster.local.");
        assert_eq!(
            (dns.port, dns.refresh, dns.keep, dns.max),
            (8080, 30, 600, 16)
        );
        // A pool with endpoints only has none of them.
        let bare = tuned("");
        assert!(bare.health.is_none() && bare.outlier.is_none() && bare.breaker.is_none());
        assert!(bare.retry.is_none() && bare.limit.is_none() && bare.dns.is_none());
    }

    #[test]
    fn the_example_of_the_record_is_read_in_every_format() {
        let text = r#"upstream name="app-stable" {
    dns "app.prod.svc.cluster.local." port=8080 refresh=30 keep=600 max=16
    health path="/healthz" host="app.internal" interval=10 timeout=2 fail=3 pass=2
    outlier failures=5 eject=30 max-eject=300 max-share=50 timeouts=#false
    outlier-status 502 503 504
    breaker window=10 min-requests=20 failures=50 open=5 max-open=60
    retry attempts=2 budget=10 within=5 timeouts=#false
    retry-method "PUT"
    retry-status 503
    limit requests=2048 endpoint-requests=256
    on-no-healthy "refuse"
}
upstream name="app-canary" {
    endpoint "10.20.7.10:8080" weight=2
    endpoint "10.20.7.11:8080"
    health path="/healthz" host="app.internal"
    limit endpoint-requests=64
}"#;
        let cfg = parse(text).unwrap();
        let stable = &cfg.pools[0];
        assert_eq!(stable.outlier_status, [502, 503, 504]);
        assert_eq!(stable.retry_method, ["PUT"]);
        assert_eq!(stable.retry_status, [503]);
        assert_eq!(stable.on_no_healthy, Some(NoHealthy::Refuse));
        assert_eq!(stable.limit.as_ref().unwrap().requests, Some(2048));
        assert_eq!(cfg.pools[1].limit.as_ref().unwrap().endpoint_requests, 64);
        let json = serde_json::to_string(&cfg).unwrap();
        assert_eq!(cfg, Config::parse(Format::Json, &json).unwrap());
        let toml = toml::to_string(&cfg).unwrap();
        assert_eq!(cfg, Config::parse(Format::Toml, &toml).unwrap());
        assert!(json.contains("\"on-no-healthy\":\"refuse\""), "{json}");
        assert_eq!(
            tuned(&format!("{HEALTH}; on-no-healthy \"use-all\"")).on_no_healthy,
            Some(NoHealthy::UseAll)
        );
    }

    #[test]
    fn every_number_is_refused_one_below_and_one_above_its_range() {
        // The line, the setting, its lowest and its highest value, and
        // what else the line needs.
        let ranges = [
            (
                "health",
                "interval",
                1,
                300,
                " path=\"/\" host=\"a\" timeout=1",
            ),
            ("health", "timeout", 1, 10, " path=\"/\" host=\"a\""),
            ("health", "fail", 1, 10, " path=\"/\" host=\"a\""),
            ("health", "pass", 1, 10, " path=\"/\" host=\"a\""),
            ("outlier", "failures", 1, 100, ""),
            ("outlier", "eject", 1, 300, ""),
            ("outlier", "max-eject", 30, 3600, ""),
            ("outlier", "max-share", 1, 100, ""),
            ("breaker", "window", 1, 300, ""),
            ("breaker", "min-requests", 1, 65536, ""),
            ("breaker", "failures", 1, 100, ""),
            ("breaker", "open", 1, 60, ""),
            ("breaker", "max-open", 5, 3600, ""),
            ("retry", "attempts", 2, 3, ""),
            ("retry", "budget", 1, 50, ""),
            ("retry", "within", 1, 60, ""),
            ("limit", "requests", 1, 2_097_152, ""),
            ("limit", "endpoint-requests", 1, 65536, ""),
        ];
        for (line, setting, low, high, rest) in ranges {
            let set = |value: u32| parse(&with(&format!("{line} {setting}={value}{rest}")));
            for value in [low, high] {
                assert!(set(value).is_ok(), "{line} {setting}={value}");
            }
            for value in [low - 1, high + 1] {
                let error = set(value).expect_err(setting).to_string();
                assert!(
                    error.contains(&format!("{setting} of {line} is ")),
                    "{error}"
                );
            }
            for value in ["-1", "4294967296", "\"5\"", "1.5"] {
                let text = with(&format!("{line} {setting}={value}{rest}"));
                assert!(parse(&text).is_err(), "{line} {setting}={value}");
            }
        }
        // The ceilings that follow another setting of the line.
        assert!(parse(&with("health path=\"/\" host=\"a\" interval=1")).is_err());
        assert!(parse(&with("health path=\"/\" host=\"a\" interval=1 timeout=1")).is_ok());
        assert!(
            parse(&with(
                "health path=\"/\" host=\"a\" interval=300 timeout=300"
            ))
            .is_ok()
        );
        assert!(parse(&with("outlier eject=3600 max-eject=3600")).is_ok());
        assert!(parse(&with("outlier eject=301")).is_err());
        assert!(parse(&with("breaker open=300 max-open=300")).is_ok());
        assert!(parse(&with("breaker open=61")).is_err());
        let dns = |rest: &str| format!("upstream name=\"app\" {{ dns \"app.internal\" {rest} }}");
        for (setting, low, high) in [("refresh", 5, 300), ("keep", 0, 3600), ("max", 1, 32)] {
            for value in [low, high] {
                assert!(
                    parse(&dns(&format!("port=1 {setting}={value}"))).is_ok(),
                    "{setting}"
                );
            }
            assert!(
                parse(&dns(&format!("port=1 {setting}={}", high + 1))).is_err(),
                "{setting}"
            );
            if low > 0 {
                assert!(
                    parse(&dns(&format!("port=1 {setting}={}", low - 1))).is_err(),
                    "{setting}"
                );
            }
        }
        for port in ["port=65535", "port=1"] {
            assert!(parse(&dns(port)).is_ok(), "{port}");
        }
        for port in ["", "port=0", "port=65536", "port=\"80\""] {
            assert!(parse(&dns(port)).is_err(), "{port}");
        }
    }

    #[test]
    fn a_pool_has_one_source_and_a_name_is_a_host_name() {
        let source = "the pool app needs endpoint lines or one dns line";
        assert_eq!(refusal("upstream name=\"app\" { }"), source);
        assert_eq!(
            refusal(&format!("upstream name=\"app\" {{ {HEALTH} }}")),
            source
        );
        assert_eq!(refusal(&with("dns \"app.internal\" port=80")), source);
        let named = |name: &str| format!("upstream name=\"app\" {{ dns \"{name}\" port=80 }}");
        let long = format!(
            "{}.{}",
            "a".repeat(63),
            ["b".repeat(63), "c".repeat(63), "d".repeat(61)].join(".")
        );
        assert_eq!(long.len(), 253);
        for name in [
            "app",
            "app.internal",
            "app.internal.",
            "xn--bcher-kva.example",
            &long,
        ] {
            assert!(parse(&named(name)).is_ok(), "{name}");
        }
        for name in [
            "",
            ".",
            "10.20.0.1",
            "10.20.0.1.",
            "::1",
            "[::1]",
            "app..internal",
            "app.internal..",
            "-app.internal",
            "app_one.internal",
            "*.internal",
            "app.internal:80",
            "app/internal",
            "app internal",
            "app\\tinternal",
            &format!("a{long}"),
        ] {
            assert!(parse(&named(name)).is_err(), "{name:?}");
        }
        // A name is asked only where the host allows networks.
        let bare =
            crate::upstream::model::tests::BASE.replace("upstream_network \"10.20.0.0/16\"\n", "");
        let text = format!("{bare}{}\n", named("app.internal"));
        let error = Config::parse(Format::Kdl, &text).unwrap_err().to_string();
        assert!(error.contains("needs an upstream_network"), "{error}");
        // At most 16 pools ask, and an answer counts with its `max`.
        let asking = |count: usize, max: u32| -> String {
            let one = |i: usize| {
                format!("upstream name=\"d{i}\" {{ dns \"app{i}.internal\" port=80 max={max} }}\n")
            };
            (0..count).map(one).collect()
        };
        assert!(parse(&asking(16, 32)).is_ok());
        assert_eq!(refusal(&asking(17, 1)), "at most 16 pools with a dns line");
        let over = format!("{}{}", asking(16, 32), pool("last", 0, 1));
        assert_eq!(
            refusal(&over),
            "at most 512 endpoints in all pools together"
        );
    }

    #[test]
    fn a_probe_takes_a_path_and_a_host_that_are_safe_in_a_request() {
        let probe =
            |path: &str, host: &str| with(&format!("health path=\"{path}\" host=\"{host}\""));
        let long = format!("/{}", "p".repeat(255));
        for path in ["/", "/healthz", "/a/b?c=d&e=%20", &long] {
            assert!(parse(&probe(path, "app.internal")).is_ok(), "{path}");
        }
        for path in [
            "",
            "healthz",
            "http://other/healthz",
            "/a b",
            "/a\\r\\nHost: other",
            "/a\\tb",
            "/a\\u{0}",
            "/a\\u{7f}",
            "/caf\\u{e9}",
            "/a#b",
            &format!("{long}p"),
        ] {
            assert!(parse(&probe(path, "app.internal")).is_err(), "{path:?}");
        }
        for host in ["a", "app.internal:8080", "[fd00::1]:80", &"h".repeat(253)] {
            assert!(parse(&probe("/", host)).is_ok(), "{host}");
        }
        for host in [
            "",
            "a b",
            "a\\r\\nX-Other: 1",
            "a\\tb",
            "caf\\u{e9}",
            &"h".repeat(254),
        ] {
            assert!(parse(&probe("/", host)).is_err(), "{host:?}");
        }
        assert!(parse(&with("health path=\"/\"")).is_err());
        assert!(parse(&with("health host=\"a\"")).is_err());
        assert!(parse(&with("health \"/\" host=\"a\"")).is_err());
    }

    #[test]
    fn lists_take_only_their_fixed_values_once() {
        for list in ["502", "503", "504", "502 503 504", "504 502"] {
            assert!(
                parse(&with(&format!("outlier; outlier-status {list}"))).is_ok(),
                "{list}"
            );
            assert!(
                parse(&with(&format!("retry; retry-status {list}"))).is_ok(),
                "{list}"
            );
            // Without the line that they belong to they say nothing.
            assert!(
                parse(&with(&format!("outlier-status {list}"))).is_err(),
                "{list}"
            );
            assert!(
                parse(&with(&format!("retry-status {list}"))).is_err(),
                "{list}"
            );
        }
        for list in [
            "",
            "500",
            "200",
            "501",
            "505",
            "502 502",
            "502 503 504 502",
            "\"502\"",
            "65536",
            "-502",
        ] {
            assert!(
                parse(&with(&format!("outlier; outlier-status {list}"))).is_err(),
                "{list}"
            );
            assert!(
                parse(&with(&format!("retry; retry-status {list}"))).is_err(),
                "{list}"
            );
        }
        for list in ["\"PUT\"", "\"DELETE\"", "\"PUT\" \"DELETE\""] {
            assert!(
                parse(&with(&format!("retry; retry-method {list}"))).is_ok(),
                "{list}"
            );
            assert!(
                parse(&with(&format!("retry-method {list}"))).is_err(),
                "{list}"
            );
        }
        for list in [
            "",
            "\"POST\"",
            "\"PATCH\"",
            "\"GET\"",
            "\"put\"",
            "\"PUT\" \"PUT\"",
            "\"PUT \"",
            "1",
        ] {
            assert!(
                parse(&with(&format!("retry; retry-method {list}"))).is_err(),
                "{list}"
            );
        }
        for choice in ["\"refuse\"", "\"use-all\""] {
            assert!(parse(&with(&format!("{HEALTH}; on-no-healthy {choice}"))).is_ok());
            assert!(parse(&with(&format!("on-no-healthy {choice}"))).is_err());
        }
        for choice in [
            "",
            "\"all\"",
            "\"Refuse\"",
            "#true",
            "\"refuse\" \"use-all\"",
            "\"refuse\" x=1",
        ] {
            assert!(
                parse(&with(&format!("{HEALTH}; on-no-healthy {choice}"))).is_err(),
                "{choice}"
            );
        }
    }

    #[test]
    fn a_line_appears_once_and_takes_only_its_settings() {
        for line in [HEALTH, "outlier", "breaker", "retry", "limit"] {
            assert!(parse(&with(&format!("{line}; {line}"))).is_err(), "{line}");
            assert!(parse(&with(&format!("{line} other=1"))).is_err(), "{line}");
            assert!(parse(&with(&format!("{line} 1"))).is_err(), "{line}");
            assert!(parse(&with(&format!("{line} {{ }}"))).is_err(), "{line}");
        }
        for twice in [
            "outlier; outlier-status 502; outlier-status 503",
            "retry; retry-status 502; retry-status 503",
            "retry; retry-method \"PUT\"; retry-method \"DELETE\"",
            "retry; retry-status 502 x=1",
            "outlier timeouts=1",
            "retry timeouts=\"yes\"",
        ] {
            assert!(parse(&with(twice)).is_err(), "{twice}");
        }
        let two =
            "upstream name=\"app\" { dns \"a.internal\" port=80; dns \"b.internal\" port=80 }";
        assert!(parse(two).is_err());
        assert!(parse("upstream name=\"app\" { dns port=80 }").is_err());
        assert!(
            parse("upstream name=\"app\" { dns \"a.internal\" \"b.internal\" port=80 }").is_err()
        );
        assert!(parse("upstream name=\"app\" { dns \"a.internal\" port=80 srv=#true }").is_err());
    }

    #[test]
    fn a_proxy_does_not_start_with_a_line_that_nothing_acts_on() {
        assert_eq!(parse(&with("")).unwrap().unserved(), None);
        let tls = with("tls { server-name \"app.internal\" }");
        assert_eq!(parse(&tls).unwrap().unserved(), None);
        // Several endpoints are served. With one more line they are not.
        let two = with("endpoint \"10.20.0.2:80\"");
        assert_eq!(parse(&two).unwrap().unserved(), None);
        // A limit is served, also with several endpoints.
        let limited = with("endpoint \"10.20.0.2:80\"; limit requests=8 endpoint-requests=2");
        assert_eq!(parse(&limited).unwrap().unserved(), None);
        // Outlier detection is served too, with and without named statuses.
        for outlier in ["outlier", "outlier; outlier-status 502 503"] {
            assert_eq!(parse(&with(outlier)).unwrap().unserved(), None);
        }
        for (lines, part) in [
            (HEALTH.to_owned(), "a health line"),
            (
                format!("{HEALTH}; on-no-healthy \"use-all\""),
                "a health line",
            ),
            ("breaker".to_owned(), "a breaker line"),
            ("retry".to_owned(), "a retry line"),
        ] {
            let cfg = parse(&with(&lines)).unwrap();
            let reason = cfg.unserved().unwrap();
            assert!(
                reason.contains(&format!("the pool app has {part}")),
                "{reason}"
            );
            assert!(crate::service::serve(cfg).is_err(), "{lines}");
        }
        let cfg = parse("upstream name=\"app\" { dns \"app.internal\" port=80 }").unwrap();
        assert!(cfg.unserved().unwrap().contains("a dns line"));
        // A route and a fixed listener can name such a pool: it is known.
        assert_eq!(cfg.peer("app", false), None);
        let fixed = crate::upstream::model::tests::BASE
            .replace("mode=\"gateway\"", "mode=\"waf\" fixed=\"app\"");
        let text = format!("{fixed}upstream name=\"app\" {{ dns \"app.internal\" port=80 }}\n");
        assert!(Config::parse(Format::Kdl, &text).is_ok());
        assert!(
            Config::parse(
                Format::Kdl,
                &text.replace("fixed=\"app\"", "fixed=\"none\"")
            )
            .is_err()
        );
    }
}
