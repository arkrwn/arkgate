use crate::{AuditRecord, ListenerMode, metrics::Metrics, snapshot::now};
use std::{
    io::{self, Write},
    net::IpAddr,
    sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering},
        mpsc::{self, SyncSender},
    },
};

/// Longest text from a request in a record, in bytes.
const LONGEST: usize = 256;

/// At most `LONGEST` bytes, with a mark when something is missing.
fn short(text: &str) -> String {
    if text.len() <= LONGEST {
        return text.to_owned();
    }
    format!("{}...", &text[..text.floor_char_boundary(LONGEST)])
}

fn referer(value: &http::HeaderValue) -> Option<String> {
    let uri = value.to_str().ok()?.parse::<http::Uri>().ok()?;
    let scheme = uri.scheme_str()?;
    if !matches!(scheme, "http" | "https") {
        return None;
    }
    let authority = uri.authority()?.as_str().rsplit('@').next()?;
    let host = uri.host()?;
    if host.is_empty() || (authority != host && uri.port_u16().is_none()) {
        return None;
    }
    if host.starts_with('[') {
        host.strip_prefix('[')?
            .strip_suffix(']')?
            .parse::<std::net::Ipv6Addr>()
            .ok()?;
    }
    Some(short(&format!("{scheme}://{authority}{}", uri.path())))
}

impl AuditRecord {
    /// Record only the request details selected at startup.
    pub fn describe(
        &mut self,
        request: &pingora::http::RequestHeader,
        details: bool,
        names: &[String],
    ) {
        self.method = short(request.method.as_str());
        self.protocol = crate::protocol(request.version);
        if !details {
            return;
        }
        let header = |name| request.headers.get(name).and_then(|v| v.to_str().ok());
        self.host = crate::strict::request_host(request).map(short);
        self.path = Some(short(request.uri.path()));
        self.user_agent = header("user-agent").map(short);
        self.origin = header("origin").map(short);
        self.referer = request.headers.get("referer").and_then(referer);
        for name in names {
            let mut values = request.headers.get_all(name).iter().filter_map(|v| {
                if name == "referer" {
                    referer(v)
                } else {
                    v.to_str().ok().map(short)
                }
            });
            if let Some(mut joined) = values.next() {
                for value in values {
                    if joined.len() > LONGEST {
                        break;
                    }
                    joined.push_str(", ");
                    joined.push_str(&value);
                }
                self.headers.insert(name.clone(), short(&joined));
            }
        }
    }

    pub fn start(mode: ListenerMode, peer: IpAddr, policy: String) -> Self {
        static SEQUENCE: AtomicU64 = AtomicU64::new(1);
        Self {
            timestamp: now(),
            request_id: SEQUENCE.fetch_add(1, Ordering::Relaxed),
            trace: None,
            trace_context: None,
            policy,
            mode,
            method: String::new(),
            protocol: "",
            host: None,
            path: None,
            user_agent: None,
            referer: None,
            origin: None,
            transform: None,
            cache: None,
            aggregate: None,
            aggregate_failed: None,
            upstream: None,
            endpoint: None,
            attempts: None,
            breaker: None,
            split: None,
            headers: Default::default(),
            country: None,
            asn: None,
            lists: Vec::new(),
            peer,
            client: peer,
            ingress: None,
            route: None,
            identity_discarded: false,
            decision: "block",
            reasons: vec![],
            shadow_reasons: vec![],
            matched: vec![],
            score: None,
            engine_us: 0,
            total_us: 0,
            status: 0,
            held_ms: None,
            behavior: None,
            flow: None,
            scoring: None,
            agent: None,
            given: None,
            shape: None,
            prompt: None,
        }
    }
}

const CAPACITY: usize = 1024;
#[derive(Clone)]
pub struct Audit {
    queue: SyncSender<AuditRecord>,
    depth: Arc<AtomicUsize>,
    metrics: Metrics,
}

fn write_line(out: &mut impl Write, event: &AuditRecord, metrics: &Metrics) -> io::Result<()> {
    let mut line = serde_json::to_string(event)?;
    line.push('\n');
    metrics.remember(&line, event.decision == "allow");
    out.write_all(line.as_bytes())?;
    out.flush()
}

impl Audit {
    pub fn new(mut out: impl Write + Send + 'static, metrics: Metrics) -> io::Result<Self> {
        let (queue, rx) = mpsc::sync_channel::<AuditRecord>(CAPACITY);
        let depth = Arc::new(AtomicUsize::new(0));
        let audit = Self {
            queue,
            depth: depth.clone(),
            metrics: metrics.clone(),
        };
        std::thread::Builder::new()
            .name("audit".into())
            .spawn(move || {
                for event in rx {
                    if write_line(&mut out, &event, &metrics).is_err() {
                        metrics.dropped(event.decision)
                    }
                    depth.fetch_sub(1, Ordering::Release);
                }
            })?;
        Ok(audit)
    }

    /// Whether every record so far has been written.
    pub fn written(&self) -> bool {
        self.depth.load(Ordering::Acquire) == 0
    }

    pub fn submit(&self, event: AuditRecord) {
        self.metrics.record(&event);
        let decision = event.decision;
        let queued = self.depth.fetch_add(1, Ordering::Relaxed);
        // Keep a quarter of the queue available for enforced outcomes.
        if (matches!(decision, "allow" | "shadow") && queued >= CAPACITY * 3 / 4)
            || self.queue.try_send(event).is_err()
        {
            self.depth.fetch_sub(1, Ordering::Relaxed);
            self.metrics.dropped(decision);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn referer_keeps_only_http_location() {
        let clean = |raw: &[u8]| referer(&http::HeaderValue::from_bytes(raw).unwrap());
        assert_eq!(
            clean(b"https://user:pass@example.com:8080/page?q=hidden#hidden").as_deref(),
            Some("https://example.com:8080/page")
        );
        assert_eq!(
            clean(b"http://[::1]/page#hidden").as_deref(),
            Some("http://[::1]/page")
        );
        for raw in [
            b"ftp://example.com/".as_slice(),
            b"/relative",
            b"http://:80/",
            b"http://host:bad/",
            b"http://host/\xff",
        ] {
            assert_eq!(clean(raw), None);
        }
    }

    #[test]
    fn selected_headers_obey_detail_and_length_limits() {
        let mut event =
            AuditRecord::start(ListenerMode::Waf, "192.0.2.1".parse().unwrap(), "1".into());
        let mut request = pingora::http::RequestHeader::build("GET", b"/", None).unwrap();
        let long = "a".repeat(300);
        request.insert_header("origin", &long).unwrap();
        request
            .insert_header("referer", "http://host/path?hidden")
            .unwrap();
        request.insert_header("x-app", &long).unwrap();
        let names = ["referer".to_owned(), "x-app".to_owned()];
        event.describe(&request, false, &names);
        assert!(event.origin.is_none() && event.referer.is_none() && event.headers.is_empty());
        event.describe(&request, true, &names);
        assert_eq!(event.origin, Some(short(&long)));
        assert_eq!(event.headers["x-app"], short(&long));
        assert_eq!(event.headers["referer"], "http://host/path");
    }

    #[test]
    fn audit_host_keeps_the_validated_authority_and_port() {
        let mut event =
            AuditRecord::start(ListenerMode::Waf, "192.0.2.1".parse().unwrap(), "1".into());
        let mut request = pingora::http::RequestHeader::build("GET", b"/", None).unwrap();
        request.set_uri("https://example.com:8443/valid".parse().unwrap());
        event.describe(&request, true, &[]);
        assert_eq!(event.host.as_deref(), Some("example.com:8443"));
    }

    #[test]
    fn one_line_per_event_and_reserved_block_capacity() {
        let metrics = Metrics::new().unwrap();
        metrics.reload("success", "1-example");
        let mut event = AuditRecord::start(
            ListenerMode::Waf,
            "192.0.2.1".parse().unwrap(),
            "1-example".into(),
        );
        event.matched.push("rule\nname".into());
        let target = format!("/a{}?token=hidden", "\u{e9}".repeat(200));
        let target = target.replace('\u{e9}', "%C3%A9");
        let mut request =
            pingora::http::RequestHeader::build("POST", target.as_bytes(), None).unwrap();
        request.insert_header("host", "example.com").unwrap();
        request.insert_header("cookie", "hidden").unwrap();
        request.insert_header("user-agent", "synthetic/1").unwrap();
        event.describe(&request, false, &[]);
        assert_eq!((event.method.as_str(), &event.path), ("POST", &None));
        event.describe(&request, true, &[]);
        assert_eq!(event.host.as_deref(), Some("example.com"));
        assert_eq!(event.user_agent.as_deref(), Some("synthetic/1"));
        assert_eq!(event.protocol, "HTTP/1.1");
        let path = event.path.as_deref().unwrap();
        assert!(path.starts_with("/a%C3") && path.ends_with("..."));
        assert_eq!(path.len(), LONGEST + 3);
        event.engine_us = 10;
        let mut out = Vec::new();
        write_line(&mut out, &event, &metrics).unwrap();
        assert_eq!(out.iter().filter(|&&b| b == b'\n').count(), 1);
        assert!(!String::from_utf8_lossy(&out).contains("hidden"));
        let value: serde_json::Value = serde_json::from_slice(&out).unwrap();
        for key in ["headers", "body", "cookie", "authorization", "url", "query"] {
            assert!(value.get(key).is_none())
        }
        let (queue, rx) = mpsc::sync_channel(1);
        let audit = Audit {
            queue,
            depth: Arc::new(AtomicUsize::new(768)),
            metrics: metrics.clone(),
        };
        let mut allow = event.clone();
        allow.decision = "allow";
        audit.submit(allow);
        audit.submit(event.clone());
        audit.submit(event);
        assert_eq!(rx.try_recv().unwrap().decision, "block");
        let text = String::from_utf8(metrics.render().unwrap()).unwrap();
        for line in [
            "arkgate_engine_seconds_count 3",
            "arkgate_request_seconds_count 3",
            "arkgate_decisions_total",
            "arkgate_reload_total",
            "arkgate_policy_info",
            "arkgate_audit_dropped_total{decision=\"allow\"} 1",
            "arkgate_audit_dropped_total{decision=\"block\"} 1",
        ] {
            assert!(text.contains(line), "{line}");
        }
    }
}
