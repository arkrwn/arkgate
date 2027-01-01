//! Active health checks, section 1. Experimental, off without
//! a `health` line.
//!
//! The proxy sends a small `GET` to each endpoint of a pool that has a
//! `health` line: over TLS when the pool has `tls`, verified as for a
//! request. The probe carries nothing of any client. It reads the head of
//! the answer and closes the connection: the body is never read and a
//! redirect is not followed. Every endpoint has a probe of its own that
//! starts after a random part of one interval and then waits 80 to 120
//! percent of it, so that probes do not come in step. At most 64 probes run
//! in one process. A probe without a place is skipped and counted.
//!
//! One thread, `upstream-health`, runs a small runtime of its own for the
//! probes, in the manner of the `policy-reload` thread.
use super::{
    Trust,
    model::Pool,
    select::Rng,
    tuning::{Health as Line, NoHealthy},
};
use crate::config::Target;
use pingora::{http::RequestHeader, prelude::HttpPeer};
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU32, Ordering},
    },
    time::Duration,
};
use tokio::sync::Semaphore;

/// Most probes in progress in one process.
pub const MAX_PROBES: usize = 64;
/// The statuses that a probe accepts when the file names none.
const DEFAULT_OK: std::ops::RangeInclusive<u16> = 200..=299;
const AGENT: &str = "arkgate-health/1";

/// The state of the endpoints of a pool, as the probes left it.
pub struct State {
    /// By place in the pool. Every endpoint starts usable, as every address
    /// does without a check, and its first probe decides quickly.
    up: Box<[AtomicBool]>,
    /// One bit for each place that has an endpoint. A pool of the file has
    /// all of them for good.
    seated: AtomicU32,
    refuse: bool,
    line: Line,
    ok: Vec<u16>,
}

impl State {
    pub fn of(pool: &Pool) -> Option<Self> {
        let line = pool.health.clone()?;
        // A pool with a `dns` line has as many places as an answer may
        // bring, and none of them has an endpoint at the start.
        let (places, seated) = match &pool.dns {
            Some(dns) => (dns.max as usize, 0),
            None => (
                pool.endpoints.len(),
                super::retry::bits(pool.endpoints.len()),
            ),
        };
        let up = (0..places).map(|_| AtomicBool::new(true)).collect();
        Some(Self {
            up,
            seated: AtomicU32::new(seated),
            refuse: !matches!(pool.on_no_healthy, Some(NoHealthy::UseAll)),
            line,
            ok: pool.health_status.clone(),
        })
    }

    pub fn is_up(&self, at: usize) -> bool {
        self.up.get(at).is_none_or(|up| up.load(Ordering::Relaxed))
    }

    /// Whether a pool without a healthy endpoint refuses its requests, or
    /// goes on with the endpoints that the outlier detection allows.
    pub fn refuses(&self) -> bool {
        self.refuse
    }

    /// Whether a place has an endpoint.
    fn sits(&self, at: usize) -> bool {
        self.seated.load(Ordering::Relaxed) & super::retry::bit(at) != 0
    }

    /// Every endpoint that the pool has is down. A pool without an endpoint
    /// is not asked here: it answers before.
    pub fn all_down(&self) -> bool {
        let mut any = false;
        for (at, up) in self.up.iter().enumerate() {
            if !self.sits(at) {
                continue;
            }
            if up.load(Ordering::Relaxed) {
                return false;
            }
            any = true;
        }
        any
    }

    pub fn down(&self) -> usize {
        self.up
            .iter()
            .enumerate()
            .filter(|(at, up)| self.sits(*at) && !up.load(Ordering::Relaxed))
            .count()
    }

    /// Gives a place an endpoint or takes it away. A new endpoint starts
    /// usable, as one of the file does, and its first probe decides.
    pub fn seat(&self, at: usize, on: bool) {
        let bit = super::retry::bit(at);
        if let Some(up) = self.up.get(at) {
            up.store(true, Ordering::Relaxed);
        }
        if on {
            self.seated.fetch_or(bit, Ordering::Relaxed);
        } else {
            self.seated.fetch_and(!bit, Ordering::Relaxed);
        }
    }

    fn set(&self, at: usize, up: bool) -> bool {
        self.up
            .get(at)
            .is_some_and(|slot| slot.swap(up, Ordering::Relaxed) != up)
    }

    fn accepts(&self, status: u16) -> bool {
        if self.ok.is_empty() {
            DEFAULT_OK.contains(&status)
        } else {
            self.ok.contains(&status)
        }
    }
}

/// Successes and failures in a row of one endpoint, kept by its probe.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Streak {
    passes: u32,
    fails: u32,
}

impl Streak {
    /// Counts one result and says the new state when it changes: `Some(false)`
    /// when `fail` failures in a row take an endpoint down, `Some(true)` when
    /// `pass` successes in a row bring it back.
    pub fn judge(&mut self, ok: bool, up: bool, fail: u32, pass: u32) -> Option<bool> {
        if ok {
            self.fails = 0;
            self.passes = self.passes.saturating_add(1);
            (!up && self.passes >= pass).then_some(true)
        } else {
            self.passes = 0;
            self.fails = self.fails.saturating_add(1);
            (up && self.fails >= fail).then_some(false)
        }
    }
}

/// 80 to 120 percent of `base_ms`.
pub fn jitter(base_ms: u64, rng: &mut Rng) -> u64 {
    let span = base_ms / 5 * 2;
    base_ms - base_ms / 5 + rng.below(span.saturating_add(1))
}

/// The request of a probe: a fixed `GET` with a `Host`. Nothing of a client.
/// `connection: close` is for HTTP/1 only: HTTP/2 forbids the header (RFC
/// 9113, 8.2.2) and a strict upstream resets the stream for it.
fn head(line: &Line, http1: bool) -> pingora::Result<Box<RequestHeader>> {
    let mut head = RequestHeader::build("GET", line.path.as_bytes(), None)?;
    head.insert_header("host", line.host.as_str())?;
    head.insert_header("user-agent", AGENT)?;
    head.insert_header("accept", "*/*")?;
    if http1 {
        head.insert_header("connection", "close")?;
    }
    Ok(Box::new(head))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Verdict {
    Pass,
    Status,
    Connect,
    Timeout,
}

impl Verdict {
    fn word(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Status => "status",
            Self::Connect => "connect",
            Self::Timeout => "timeout",
        }
    }
}

/// One probe. The time covers connect, handshake and the head of the answer.
async fn probe(
    connector: &pingora::connectors::http::Connector,
    trust: &Trust,
    state: &State,
    target: Target,
) -> Verdict {
    let limit = Duration::from_secs(u64::from(state.line.timeout));
    let Ok(mut peer) = trust.peer(target) else {
        return Verdict::Connect;
    };
    shorten(&mut peer, limit);
    let run = async {
        let (mut session, _) = connector
            .get_http_session(&peer)
            .await
            .map_err(|_| Verdict::Connect)?;
        trust
            .admit(&peer, session.digest())
            .map_err(|_| Verdict::Connect)?;
        let http1 = matches!(
            session,
            pingora::protocols::http::client::HttpSession::H1(_)
        );
        let request = head(&state.line, http1).map_err(|_| Verdict::Connect)?;
        session
            .write_request_header(request)
            .await
            .map_err(|_| Verdict::Connect)?;
        session
            .read_response_header()
            .await
            .map_err(|_| Verdict::Connect)?;
        let status = session.response_header().map_or(0, |h| h.status.as_u16());
        // The session is dropped here with its connection. The body is
        // never read.
        Ok::<_, Verdict>(if state.accepts(status) {
            Verdict::Pass
        } else {
            Verdict::Status
        })
    };
    match tokio::time::timeout(limit, run).await {
        Ok(Ok(result) | Err(result)) => result,
        Err(_) => Verdict::Timeout,
    }
}

fn shorten(peer: &mut HttpPeer, limit: Duration) {
    peer.options.connection_timeout = Some(limit);
    peer.options.total_connection_timeout = Some(limit);
    peer.options.read_timeout = Some(limit);
    peer.options.write_timeout = Some(limit);
    peer.options.idle_timeout = Some(Duration::from_secs(1));
}

/// The loop of one endpoint.
async fn watch(
    trust: Arc<Trust>,
    gate: Arc<Semaphore>,
    connector: Arc<pingora::connectors::http::Connector>,
    pool: Arc<super::pools::Served>,
    at: usize,
    mut rng: Rng,
) {
    let Some(state) = pool.health() else { return };
    let every = u64::from(state.line.interval) * 1000;
    // No check storm at the start: each endpoint waits a random part of one
    // interval first.
    tokio::time::sleep(Duration::from_millis(rng.below(every.max(1)))).await;
    let mut streak = Streak::default();
    let mut probed = None;
    loop {
        // A place of a pool with a `dns` line has the endpoint of the last
        // answer, or none. Another endpoint starts its own count.
        let Some(target) = pool.target_at(at) else {
            probed = None;
            streak = Streak::default();
            tokio::time::sleep(Duration::from_millis(jitter(every, &mut rng))).await;
            continue;
        };
        if probed != Some(target.address) {
            probed = Some(target.address);
            streak = Streak::default();
        }
        match gate.try_acquire() {
            Err(_) => trust.stat(|s| s.health_check(pool.name(), "skipped")),
            Ok(_place) => {
                let result = probe(&connector, &trust, state, target).await;
                trust.stat(|s| s.health_check(pool.name(), result.word()));
                let up = state.is_up(at);
                let ok = result == Verdict::Pass;
                // An answer of the resolver can change the place while the
                // probe runs. Its result is of the endpoint before.
                if pool.target_at(at).map(|t| t.address) != probed {
                    continue;
                }
                if let Some(now_up) = streak.judge(ok, up, state.line.fail, state.line.pass)
                    && state.set(at, now_up)
                {
                    let to = if now_up { "up" } else { "down" };
                    trust.stat(|s| s.health_change(pool.name(), to));
                    eprintln!(
                        "upstream {}: an endpoint is {to} by its health check",
                        pool.name()
                    );
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(jitter(every, &mut rng))).await;
    }
}

/// Starts the probes of every pool that has a `health` line. Nothing runs,
/// and no thread starts, for a file without one.
pub fn start(trust: Arc<Trust>) -> std::io::Result<()> {
    let mut work = Vec::new();
    for pool in trust.pools().iter() {
        if pool.health().is_none() {
            continue;
        }
        for at in 0..pool.places() {
            work.push((pool.clone(), at));
        }
    }
    if work.is_empty() {
        return Ok(());
    }
    std::thread::Builder::new()
        .name("upstream-health".into())
        .spawn(move || {
            let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                eprintln!("upstream health checks could not start");
                return;
            };
            let gate = Arc::new(Semaphore::new(MAX_PROBES));
            // Its own connector: a probe never takes a connection that a
            // request uses, and never leaves one for a request.
            let connector = Arc::new(pingora::connectors::http::Connector::new(None));
            runtime.block_on(async move {
                let mut seed = Rng::seeded().unwrap_or_else(|_| Rng::new(1));
                for (pool, at) in work {
                    let rng = Rng::new(seed.below(u64::MAX));
                    tokio::spawn(watch(
                        trust.clone(),
                        gate.clone(),
                        connector.clone(),
                        pool,
                        at,
                        rng,
                    ));
                }
                std::future::pending::<()>().await;
            });
        })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn thresholds_of_the_streaks() {
        let mut s = Streak::default();
        assert_eq!(s.judge(false, true, 3, 2), None);
        assert_eq!(s.judge(false, true, 3, 2), None);
        assert_eq!(s.judge(false, true, 3, 2), Some(false));
        assert_eq!(s.judge(true, false, 3, 2), None);
        assert_eq!(s.judge(false, false, 3, 2), None);
        assert_eq!(s.judge(true, false, 3, 2), None);
        assert_eq!(s.judge(true, false, 3, 2), Some(true));
    }

    #[test]
    fn jitter_stays_in_its_range() {
        let mut rng = Rng::new(5);
        for _ in 0..1000 {
            let value = jitter(10_000, &mut rng);
            assert!((8000..=12_000).contains(&value));
        }
    }

    fn line() -> Line {
        Line {
            path: "/healthz".into(),
            host: "app.internal".into(),
            interval: 5,
            timeout: 2,
            fail: 3,
            pass: 2,
        }
    }

    #[test]
    fn connection_close_is_for_http_1_only() {
        let one = head(&line(), true).unwrap();
        assert_eq!(one.headers.get("connection").unwrap(), "close");
        let two = head(&line(), false).unwrap();
        assert!(two.headers.get("connection").is_none());
        assert_eq!(two.headers.get("host").unwrap(), "app.internal");
    }

    /// An upstream that speaks HTTP/2 in cleartext with the `h2` library,
    /// which refuses a request with a connection specific header.
    #[tokio::test]
    async fn a_probe_of_an_h2c_upstream_has_no_connection_header() {
        use std::sync::Mutex;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Vec::<Vec<String>>::new()));
        let record = seen.clone();
        tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                let record = record.clone();
                tokio::spawn(async move {
                    let Ok(mut connection) = h2::server::handshake(socket).await else {
                        return;
                    };
                    while let Some(Ok((request, mut respond))) = connection.accept().await {
                        let names = request
                            .headers()
                            .keys()
                            .map(|name| name.as_str().to_owned())
                            .collect();
                        record.lock().unwrap().push(names);
                        let answer = http::Response::builder().status(200).body(()).unwrap();
                        let _ = respond.send_response(answer, true);
                    }
                });
            }
        });
        let text = format!(
            "policy \"policy.kdl\"\nstate \"snapshots\"\nmetrics \"127.0.0.1:9000\"\n\
             listener bind=\"127.0.0.1:8080\" mode=\"waf\" fixed=\"app\"\n\
             upstream name=\"app\" address=\"{address}\" h2c=#true\n"
        );
        let config = crate::config::Config::parse(arkgate_config::Format::Kdl, &text).unwrap();
        let trust = Trust::of(&config).unwrap();
        let target = Target { address, tls: None };
        assert!(trust.speaks_h2(target));
        let state = State {
            up: Box::new([AtomicBool::new(true)]),
            seated: AtomicU32::new(1),
            refuse: true,
            line: line(),
            ok: Vec::new(),
        };
        let connector = pingora::connectors::http::Connector::new(None);
        let verdict = probe(&connector, &trust, &state, target).await;
        assert_eq!(verdict, Verdict::Pass);
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 1);
        assert!(!seen[0].iter().any(|name| name == "connection"), "{seen:?}");
        assert!(seen[0].iter().any(|name| name == "user-agent"));
    }
}
