use crate::Result;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::VecDeque,
    fs,
    net::IpAddr,
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    sync::{Arc, Mutex},
};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct Settings {
    pub url: String,
    pub user: String,
    pub password_file: PathBuf,
    pub ca: Option<PathBuf>,
}

impl Settings {
    pub fn validate(&self) -> Result<()> {
        let uri: http::Uri = self.url.parse()?;
        let authority = uri.authority().ok_or("clickhouse URL needs an authority")?;
        if uri.path() != "/"
            || uri.query().is_some()
            || self.url.contains(['?', '#', '\\', '@'])
            || !self.url.is_ascii()
        {
            return Err("invalid clickhouse URL".into());
        }
        let host = uri
            .host()
            .filter(|host| !host.is_empty())
            .ok_or("clickhouse URL needs a host")?;
        let loopback = host.eq_ignore_ascii_case("localhost")
            || host
                .parse::<IpAddr>()
                .is_ok_and(|address| address.is_loopback());
        match uri.scheme_str() {
            Some("http") if loopback => {}
            Some("https") if self.ca.is_some() => {}
            Some("http") => {
                return Err("cleartext HTTP is allowed only on loopback".into());
            }
            Some("https") => return Err("HTTPS ClickHouse requires a CA file".into()),
            _ => return Err("clickhouse URL must use HTTP or HTTPS".into()),
        }
        if authority.port_u16() == Some(0) {
            return Err("clickhouse URL has an invalid port".into());
        }
        if self.user.trim().is_empty() || self.password_file.as_os_str().is_empty() {
            return Err("clickhouse requires a user and a password file".into());
        }
        Ok(())
    }

    pub fn password(&self) -> Result<String> {
        self.validate()?;
        if fs::metadata(&self.password_file)?.permissions().mode() & 0o777 != 0o600 {
            return Err("clickhouse password file must have mode 600".into());
        }
        let value = fs::read_to_string(&self.password_file)?;
        let value = value.trim();
        if value.is_empty() || value.len() > 4096 {
            return Err("invalid clickhouse password file".into());
        }
        Ok(value.to_owned())
    }
}

#[derive(Default)]
struct State {
    events: VecDeque<(Value, usize)>,
    bytes: usize,
    dropped: u64,
}

#[derive(Clone)]
pub struct Queue {
    state: Arc<Mutex<State>>,
    max_events: usize,
    max_bytes: usize,
}

impl Default for Queue {
    fn default() -> Self {
        Self::new()
    }
}

impl Queue {
    pub fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(State::default())),
            max_events: 10_000,
            max_bytes: 64 << 20,
        }
    }

    #[cfg(test)]
    fn with_limits(max_events: usize, max_bytes: usize) -> Self {
        Self {
            state: Arc::new(Mutex::new(State::default())),
            max_events,
            max_bytes,
        }
    }

    pub fn push(&self, event: Value) -> Result<()> {
        if !event.is_object() {
            return Err("a ClickHouse event must be a JSON object".into());
        }
        let bytes = serde_json::to_vec(&event)?.len() + 1;
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        if self.max_events == 0 || bytes > self.max_bytes {
            state.dropped += 1;
            return Ok(());
        }
        while !state.events.is_empty()
            && (state.events.len() >= self.max_events || state.bytes + bytes > self.max_bytes)
        {
            let (_, old) = state.events.pop_front().unwrap();
            state.bytes = state.bytes.saturating_sub(old);
            state.dropped += 1;
        }
        state.bytes += bytes;
        state.events.push_back((event, bytes));
        Ok(())
    }

    pub fn batch(&self) -> Vec<Value> {
        let state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        let mut bytes = 0;
        let mut events = Vec::new();
        for (event, length) in state.events.iter().take(100) {
            if bytes + length > self.max_bytes {
                break;
            }
            bytes += length;
            events.push(event.clone());
        }
        events
    }

    pub fn acknowledge(&self, count: usize) {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        for _ in 0..count {
            let Some((_, bytes)) = state.events.pop_front() else {
                break;
            };
            state.bytes = state.bytes.saturating_sub(bytes);
        }
    }

    pub fn len(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .events
            .len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn bytes(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .bytes
    }

    pub fn dropped(&self) -> u64 {
        self.state
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .dropped
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkgate_config::Format;

    const BASE: &str =
        "state \"admin\"\nstore \"store\"\nfiles \"policy\"\nbind \"127.0.0.1:443\"\n";

    fn parse(extra: &str) -> crate::Result<crate::config::Config> {
        crate::config::Config::parse(Format::Kdl, &format!("{BASE}{extra}"))
    }

    #[test]
    fn settings_are_optional_and_round_trip() {
        assert!(parse("").unwrap().clickhouse.is_none());
        let text = "clickhouse url=\"http://127.0.0.1:8123\" user=\"analytics\" password-file=\"secret\" ca=\"ca.pem\"\n";
        let cfg = parse(text).unwrap();
        let clickhouse = cfg.clickhouse.clone().unwrap();
        assert_eq!(clickhouse.url, "http://127.0.0.1:8123");
        assert_eq!(clickhouse.user, "analytics");
        assert_eq!(clickhouse.password_file, PathBuf::from("secret"));
        assert_eq!(clickhouse.ca, Some(PathBuf::from("ca.pem")));
        assert_eq!(
            crate::config::Config::parse(Format::Json, &serde_json::to_string(&cfg).unwrap())
                .unwrap()
                .clickhouse,
            Some(clickhouse.clone())
        );
        assert_eq!(
            crate::config::Config::parse(Format::Toml, &toml::to_string(&cfg).unwrap())
                .unwrap()
                .clickhouse,
            Some(clickhouse)
        );
    }

    #[test]
    fn invalid_settings_are_rejected() {
        for extra in [
            "clickhouse url=\"https://clickhouse.example\" user=\"analytics\" password-file=\"secret\"",
            "clickhouse url=\"ftp://127.0.0.1:8123\" user=\"analytics\" password-file=\"secret\"",
            "clickhouse url=\"http://user@127.0.0.1:8123\" user=\"analytics\" password-file=\"secret\"",
            "clickhouse url=\"http://127.0.0.1:8123/?x=1\" user=\"analytics\" password-file=\"secret\"",
            "clickhouse url=\"http://127.0.0.1:8123\" user=\"\" password-file=\"secret\"",
            "clickhouse url=\"http://127.0.0.1:8123\" user=\"analytics\"",
        ] {
            assert!(parse(extra).is_err(), "{extra}");
        }
    }

    #[test]
    fn queue_drops_the_oldest_and_accounts_for_bytes() {
        let queue = Queue::with_limits(2, 100);
        queue.push(serde_json::json!({"id": 1})).unwrap();
        queue.push(serde_json::json!({"id": 2})).unwrap();
        queue.push(serde_json::json!({"id": 3})).unwrap();
        assert_eq!(queue.dropped(), 1);
        assert_eq!(queue.batch()[0]["id"], 2);
        queue.acknowledge(1);
        assert_eq!(queue.batch()[0]["id"], 3);
        queue.acknowledge(1);
        assert!(queue.is_empty());
        assert_eq!(queue.bytes(), 0);

        let small = Queue::with_limits(10, 16);
        small
            .push(serde_json::json!({"long": "0123456789abcdef"}))
            .unwrap();
        assert!(small.is_empty());
        assert_eq!(small.dropped(), 1);
        assert!(small.push(serde_json::json!(1)).is_err());
    }

    #[test]
    fn password_file_must_be_private() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("secret");
        fs::write(&path, "secret\n").unwrap();
        let settings = Settings {
            url: "http://127.0.0.1:8123".into(),
            user: "analytics".into(),
            password_file: path.clone(),
            ca: None,
        };
        assert!(settings.password().is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(settings.password().unwrap(), "secret");
    }
}
