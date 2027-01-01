//! Experimental compression of the answers of a route.
//!
//! The answer is compressed last, in a module of the downstream session of
//! Pingora. Everything that looks at the answer (the response rules of CRS,
//! the transformation, the cache that stores it, the aggregation that builds
//! it) has seen the plain body by then, because every one of them runs
//! before the proxy writes the answer to the client, on every path.
//!
//! The coding is chosen here, from the `Accept-Encoding` of the request with
//! its quality values. Pingora does the encoding itself (gzip, brotli and
//! zstd of `pingora-core`) and adjusts the header: `Content-Encoding`, no
//! `Content-Length`, a weak `ETag`.

use arkgate_engine::ir::CompressRoute;
use async_trait::async_trait;
use bytes::Bytes;
use pingora::{
    Error, ErrorType, Result,
    http::{RequestHeader, ResponseHeader},
    modules::http::{HttpModule, HttpModuleBuilder, HttpModules, Module},
    protocols::http::compression::ResponseCompressionCtx,
    proxy::Session,
};
use prometheus::{Histogram, HistogramOpts, HistogramVec, IntCounterVec, Opts, Registry};

/// The longest `Accept-Encoding` that is read, in bytes.
const MAX_ACCEPT: usize = 1024;
/// The most entries of `Accept-Encoding` that are read.
const MAX_ENTRIES: usize = 32;

/// The counters of the compression, in the registry of the proxy.
#[derive(Clone)]
pub struct Stats {
    results: IntCounterVec,
    bytes: IntCounterVec,
    ratio: HistogramVec,
}

impl Stats {
    pub fn new(registry: &Registry) -> prometheus::Result<Self> {
        let results = IntCounterVec::new(
            Opts::new(
                "arkgate_compression_total",
                "Answers on routes with compression, by what became of them",
            ),
            &["result"],
        )?;
        let bytes = IntCounterVec::new(
            Opts::new(
                "arkgate_compression_bytes_total",
                "Bytes before (in) and after (out) compression, by coding",
            ),
            &["coding", "direction"],
        )?;
        let ratio = HistogramVec::new(
            HistogramOpts::new(
                "arkgate_compression_ratio",
                "Size after compression divided by size before, by coding",
            )
            .buckets(vec![
                0.05, 0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 1.0, 1.2,
            ]),
            &["coding"],
        )?;
        registry.register(Box::new(results.clone()))?;
        registry.register(Box::new(bytes.clone()))?;
        registry.register(Box::new(ratio.clone()))?;
        Ok(Self {
            results,
            bytes,
            ratio,
        })
    }

    fn result(&self, result: &'static str) {
        self.results.with_label_values(&[result]).inc();
    }

    fn done(&self, coding: &str, before: usize, after: usize) {
        self.result("compressed");
        let coding = match coding {
            "br" => "br",
            "zstd" => "zstd",
            _ => "gzip",
        };
        self.bytes
            .with_label_values(&[coding, "in"])
            .inc_by(before as u64);
        self.bytes
            .with_label_values(&[coding, "out"])
            .inc_by(after as u64);
        if before > 0 {
            let ratio: Histogram = self.ratio.with_label_values(&[coding]);
            ratio.observe(after as f64 / before as f64);
        }
    }
}

/// What a request on a route with compression decided before its answer.
struct Plan {
    route: CompressRoute,
    /// The coding the client takes and the route offers, if there is one.
    coding: Option<&'static str>,
    /// The answer to HEAD has no body to compress. It gets the same `Vary`
    /// as the answer to GET.
    head: bool,
}

/// The module in the downstream session of one request.
pub struct Compress {
    stats: Stats,
    plan: Option<Plan>,
    coder: Option<ResponseCompressionCtx>,
    /// The last chunk went through the encoder.
    ended: bool,
}

/// Puts the module into the downstream modules of the proxy.
pub fn register(modules: &mut HttpModules, stats: Stats) {
    modules.add_module(Box::new(Builder { stats }));
}

/// Decides, for the request of this session, what the route does with its
/// answer. The route allowed the request before this is called.
pub fn plan(s: &mut Session, route: &CompressRoute) {
    let req = s.req_header();
    let head = req.method == http::Method::HEAD;
    let mut accept = Vec::new();
    for value in req.headers.get_all(http::header::ACCEPT_ENCODING) {
        if accept.len() < MAX_ACCEPT {
            accept.extend_from_slice(value.as_bytes());
            accept.push(b',');
        }
    }
    if accept.len() > MAX_ACCEPT {
        // Not in the middle of an entry: `gzip;q=0` cut after `gzip` would
        // be a coding that the client takes.
        accept.truncate(MAX_ACCEPT);
        let whole = accept.iter().rposition(|b| *b == b',').unwrap_or(0);
        accept.truncate(whole);
    }
    let refused = if s.is_upgrade_req() {
        Some("upgrade")
    } else if req.version == http::Version::HTTP_10 || req.method == http::Method::CONNECT {
        // Chunks are of HTTP/1.1.
        Some("unframed")
    } else {
        None
    };
    let coding = if refused.is_some() {
        None
    } else {
        pick(&String::from_utf8_lossy(&accept), &route.codings)
    };
    let Some(module) = s.downstream_modules_ctx.get_mut::<Compress>() else {
        return;
    };
    if let Some(reason) = refused {
        module.stats.result(reason);
        return;
    }
    module.plan = Some(Plan {
        route: route.clone(),
        coding,
        head,
    });
}

/// The coding that the client takes with the highest quality, from the
/// codings of the route. Among equal qualities the route's order decides.
/// No header, or nothing the client takes, is no coding.
fn pick(accept: &str, offered: &[String]) -> Option<&'static str> {
    let mut named: Vec<(String, u16)> = Vec::new();
    let mut star = None;
    for item in accept.split(',').take(MAX_ENTRIES) {
        let mut parts = item.split(';');
        let name = parts.next().unwrap_or("").trim().to_ascii_lowercase();
        if name.is_empty() {
            continue;
        }
        let mut weight: u16 = 1000;
        let mut damaged = false;
        for parameter in parts {
            if let Some((key, value)) = parameter.split_once('=')
                && key.trim().eq_ignore_ascii_case("q")
            {
                match quality(value) {
                    Some(value) => weight = value,
                    None => damaged = true,
                }
            }
        }
        // An entry that cannot be read is not taken as an offer: the coding
        // that it names gets no weight, also when `*` follows.
        if damaged {
            weight = 0;
        }
        if name == "*" {
            star = Some(weight);
        } else {
            named.push((name, weight));
        }
    }
    let mut best: Option<(&'static str, u16)> = None;
    for coding in offered {
        let coding: &'static str = match coding.as_str() {
            "br" => "br",
            "zstd" => "zstd",
            "gzip" => "gzip",
            _ => continue,
        };
        let weight = named
            .iter()
            .find(|(name, _)| name == coding)
            .map(|(_, weight)| *weight)
            .or(star)
            .unwrap_or(0);
        if weight > 0 && best.is_none_or(|(_, top)| weight > top) {
            best = Some((coding, weight));
        }
    }
    best.map(|(coding, _)| coding)
}

/// A qvalue in thousandths: `0`, `1`, or a number of at most three decimals
/// between them.
fn quality(text: &str) -> Option<u16> {
    let text = text.trim();
    let (whole, fraction) = text.split_once('.').unwrap_or((text, ""));
    if fraction.len() > 3 || !fraction.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let whole: u16 = match whole {
        "0" => 0,
        "1" => 1,
        _ => return None,
    };
    let mut thousandths = 0u16;
    for place in 0..3 {
        let digit = fraction
            .as_bytes()
            .get(place)
            .map_or(0, |b| u16::from(b - b'0'));
        thousandths = thousandths * 10 + digit;
    }
    let total = whole * 1000 + thousandths;
    (total <= 1000).then_some(total)
}

/// The media type of a `Content-Type` value, in lower case and without
/// parameters.
fn media_type(value: &http::HeaderValue) -> Option<String> {
    let text = value.to_str().ok()?;
    let kind = text.split(';').next()?.trim().to_ascii_lowercase();
    (!kind.is_empty()).then_some(kind)
}

/// A stream whose chunks must reach the client as they are written, or a
/// protocol that is framed by its own. They are never compressed, whatever
/// the route lists.
fn streams(kind: &str) -> bool {
    kind == "text/event-stream" || kind.starts_with("application/grpc")
}

fn listed(patterns: &[String], kind: &str) -> bool {
    patterns.iter().any(|pattern| {
        if let Some(prefix) = pattern.strip_suffix('*') {
            // `text/*`
            kind.starts_with(prefix)
        } else if let Some(suffix) = pattern.strip_prefix("*/*") {
            // `*/*+json`
            kind.ends_with(suffix)
        } else {
            kind == pattern
        }
    })
}

fn vary(resp: &mut ResponseHeader) {
    let present = resp
        .headers
        .get_all(http::header::VARY)
        .iter()
        .any(|value| {
            value
                .as_bytes()
                .split(|b| *b == b',')
                .map(|part| part.trim_ascii())
                .any(|part| part == b"*" || part.eq_ignore_ascii_case(b"accept-encoding"))
        });
    if !present {
        let _ = resp.append_header(http::header::VARY, "Accept-Encoding");
    }
}

impl Plan {
    /// Why this answer is left as it is, or nothing when it may be
    /// compressed for some client. These depend on the answer only, so they
    /// also decide whether the answer varies on `Accept-Encoding`.
    fn refuse(&self, resp: &ResponseHeader, end: bool) -> Option<&'static str> {
        let status = resp.status.as_u16();
        if end || matches!(status, 204 | 205 | 304) {
            return Some("no-body");
        }
        if status == 206 || resp.headers.contains_key(http::header::CONTENT_RANGE) {
            return Some("range");
        }
        if resp
            .headers
            .get(http::header::CONTENT_ENCODING)
            .is_some_and(|value| {
                !value
                    .as_bytes()
                    .trim_ascii()
                    .eq_ignore_ascii_case(b"identity")
            })
        {
            return Some("encoded");
        }
        if resp
            .headers
            .get_all(http::header::CACHE_CONTROL)
            .iter()
            .any(|value| {
                value
                    .as_bytes()
                    .split(|b| *b == b',')
                    .any(|part| part.trim_ascii().eq_ignore_ascii_case(b"no-transform"))
            })
        {
            return Some("no-transform");
        }
        let kind = resp
            .headers
            .get(http::header::CONTENT_TYPE)
            .and_then(media_type);
        let Some(kind) = kind else {
            return Some("type");
        };
        if streams(&kind) || !listed(&self.route.content_types, &kind) {
            return Some("type");
        }
        let declared = resp
            .headers
            .get(http::header::CONTENT_LENGTH)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.trim().parse::<u64>().ok());
        match declared {
            Some(length) if length < self.route.min_bytes => Some("small"),
            Some(length) if length > self.route.max_bytes => Some("large"),
            _ => None,
        }
    }
}

#[async_trait]
impl HttpModule for Compress {
    async fn response_header_filter(
        &mut self,
        resp: &mut ResponseHeader,
        end_of_stream: bool,
    ) -> Result<()> {
        if self.plan.is_none() {
            return Ok(());
        }
        if resp.status.is_informational() {
            // Not the answer. After a 101 nothing is compressed.
            if resp.status == http::StatusCode::SWITCHING_PROTOCOLS {
                self.plan = None;
                self.stats.result("upgrade");
            }
            return Ok(());
        }
        let Some(plan) = self.plan.take() else {
            return Ok(());
        };
        if let Some(reason) = plan.refuse(resp, end_of_stream) {
            self.stats.result(reason);
            return Ok(());
        }
        // Whether a client gets this answer compressed depends on its
        // header, whatever this client sent.
        vary(resp);
        let Some(coding) = plan.coding.filter(|_| !plan.head) else {
            self.stats.result("no-coding");
            return Ok(());
        };
        let mut request = match RequestHeader::build("GET", b"/", None) {
            Ok(request) => request,
            Err(_) => {
                self.stats.result("error");
                return Ok(());
            }
        };
        if request.insert_header("accept-encoding", coding).is_err() {
            self.stats.result("error");
            return Ok(());
        }
        let mut coder = ResponseCompressionCtx::new(plan.route.level, false, false);
        coder.request_filter(&request);
        coder.response_header_filter(resp, false);
        if !coder.is_enabled() {
            // The encoder of Pingora left the answer alone, for a type that
            // it does not compress.
            self.stats.result("type");
            return Ok(());
        }
        // They describe the body as the upstream sent it.
        for name in ["content-md5", "digest"] {
            resp.remove_header(name);
        }
        self.coder = Some(coder);
        Ok(())
    }

    fn response_body_filter(
        &mut self,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
    ) -> Result<()> {
        let Some(coder) = self.coder.as_mut() else {
            return Ok(());
        };
        if self.ended {
            return Ok(());
        }
        let out = coder.response_body_filter(body.as_ref(), end_of_stream);
        // An encoder that failed leaves what follows as it is, under a
        // `Content-Encoding` that is no longer true. The answer is cut.
        if !coder.is_enabled() {
            self.coder = None;
            self.stats.result("error");
            return Err(Error::explain(
                ErrorType::InternalError,
                "the compression of the answer failed",
            ));
        }
        if let Some(out) = out {
            *body = (!out.is_empty() || end_of_stream).then_some(out);
        }
        if end_of_stream {
            self.finish();
        }
        Ok(())
    }

    fn response_done_filter(&mut self) -> Result<Option<Bytes>> {
        let Some(coder) = self.coder.as_mut() else {
            return Ok(None);
        };
        if self.ended {
            return Ok(None);
        }
        let out = coder.response_body_filter(None, true);
        self.finish();
        Ok(out)
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }

    fn as_any_mut(&mut self) -> &mut dyn std::any::Any {
        self
    }
}

impl Compress {
    /// The last chunk went through: the sizes are known.
    fn finish(&mut self) {
        self.ended = true;
        if let Some((coding, before, after, _)) = self.coder.as_ref().and_then(|c| c.get_info()) {
            self.stats.done(coding, before, after);
        }
    }
}

struct Builder {
    stats: Stats,
}

impl HttpModuleBuilder for Builder {
    fn init(&self) -> Module {
        Box::new(Compress {
            stats: self.stats.clone(),
            plan: None,
            coder: None,
            ended: false,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn offered(codings: &[&str]) -> Vec<String> {
        codings.iter().map(|c| (*c).to_owned()).collect()
    }

    fn pick_of(accept: &str, codings: &[&str]) -> Option<&'static str> {
        pick(accept, &offered(codings))
    }

    #[test]
    fn the_weights_of_rfc_9110_decide_and_a_zero_is_never_chosen() {
        let all = ["gzip", "br", "zstd"];
        assert_eq!(pick_of("gzip", &all), Some("gzip"));
        assert_eq!(pick_of("GZIP", &all), Some("gzip"));
        assert_eq!(pick_of(" Br ; Q=0.5 , gzip;q=0.4", &all), Some("br"));
        assert_eq!(pick_of("br;q=0.4, gzip;q=0.5", &all), Some("gzip"));
        // Equal weights: the order of the route.
        assert_eq!(pick_of("gzip, br, zstd", &all), Some("gzip"));
        assert_eq!(
            pick_of("gzip, br, zstd", &["zstd", "br", "gzip"]),
            Some("zstd")
        );
        assert_eq!(pick_of("*", &["br", "gzip"]), Some("br"));
        // `q=0` is a refusal, named or by `*`, and an explicit name beats `*`.
        assert_eq!(pick_of("gzip;q=0", &["gzip"]), None);
        assert_eq!(pick_of("gzip;q=0, *", &["gzip"]), None);
        assert_eq!(pick_of("gzip;q=0, *", &["gzip", "br"]), Some("br"));
        assert_eq!(pick_of("*;q=0", &all), None);
        assert_eq!(pick_of("*;q=0, gzip", &all), Some("gzip"));
        assert_eq!(pick_of("*;q=0.000, gzip;q=0.001", &all), Some("gzip"));
        assert_eq!(pick_of("identity;q=0", &all), None);
        assert_eq!(pick_of("identity", &all), None);
        // What the route does not offer is never chosen, whatever is asked.
        assert_eq!(pick_of("deflate, compress, br", &["gzip"]), None);
        assert_eq!(pick_of("br", &["deflate", "gzip"]), None);
        assert_eq!(pick_of("", &all), None);
        assert_eq!(pick_of(",,, ;q=1,", &all), None);
    }

    #[test]
    fn a_damaged_quality_is_never_taken_as_an_offer() {
        for damaged in [
            "gzip;q=abc",
            "gzip;q=1.5",
            "gzip;q=-1",
            "gzip;q=0.1234",
            "gzip;q=",
            "gzip;q=.5",
            "gzip;q=2",
            "gzip;q=1.001",
            "gzip;q=0,5",
            "gzip;q=+1",
            "gzip;q=1e0",
            "gzip;q=0x1",
            "gzip;q=\u{ff11}",
            "gzip;q= ;",
            "gzip;q=00",
        ] {
            assert_eq!(pick_of(damaged, &["gzip"]), None, "{damaged}");
            // Not even when a star follows: the client wrote a weight for it.
            assert_eq!(
                pick_of(&format!("{damaged}, *"), &["gzip"]),
                None,
                "{damaged}"
            );
            assert_eq!(
                pick_of(&format!("{damaged}, br"), &["gzip", "br"]),
                Some("br")
            );
        }
        // An unknown parameter does not change the weight.
        assert_eq!(pick_of("gzip;level=9", &["gzip"]), Some("gzip"));
        assert_eq!(pick_of("gzip;level=9;q=0", &["gzip"]), None);
        assert_eq!(
            pick_of("gzip;q=0.5;q=0", &["gzip"]),
            None,
            "the last q counts"
        );
    }

    #[test]
    fn a_quality_is_zero_to_one_with_three_decimals() {
        for (text, value) in [
            ("0", 0),
            ("1", 1000),
            ("0.", 0),
            ("1.", 1000),
            ("0.5", 500),
            ("0.05", 50),
            ("0.001", 1),
            ("0.999", 999),
            ("1.000", 1000),
            ("1.0", 1000),
            ("0.000", 0),
            (" 0.7 ", 700),
        ] {
            assert_eq!(quality(text), Some(value), "{text}");
        }
        for text in [
            "", "-0", "-1", "2", "01", "1.001", "0.1234", "0.5x", "abc", ".5", "1.5", "0 .5", "٠",
            "0.5.5", "1e3", "NaN", "inf",
        ] {
            assert_eq!(quality(text), None, "{text:?}");
        }
    }

    #[test]
    fn a_long_header_or_a_thousand_entries_are_read_to_a_bound_and_never_panic() {
        let all = ["gzip", "br", "zstd"];
        let many = (0..1000)
            .map(|i| format!("x{i}"))
            .collect::<Vec<_>>()
            .join(", ");
        // Only the first 32 entries are read: a coding after them is unseen.
        assert_eq!(pick_of(&format!("{many}, gzip"), &all), None);
        let near: Vec<String> = (0..MAX_ENTRIES - 1).map(|i| format!("x{i}")).collect();
        assert_eq!(
            pick_of(&format!("{}, gzip", near.join(", ")), &all),
            Some("gzip")
        );
        let wide = format!("{}gzip", " ".repeat(100_000));
        assert_eq!(pick_of(&wide, &all), Some("gzip"));
        assert_eq!(pick_of(&"a;".repeat(100_000), &all), None);
        assert_eq!(pick_of(&";".repeat(100_000), &all), None);
        assert_eq!(pick_of(&"\u{fffd}".repeat(1000), &all), None);
        assert_eq!(pick_of("gzip\0, br", &all), Some("br"));
        assert_eq!(pick_of("gz\u{fffd}ip", &all), None);
    }

    #[test]
    fn the_streams_that_are_never_compressed_and_the_patterns_that_are() {
        for kind in [
            "text/event-stream",
            "application/grpc",
            "application/grpc+proto",
            "application/grpc-web",
        ] {
            assert!(streams(kind), "{kind}");
        }
        for kind in [
            "text/html",
            "application/json",
            "text/event-streams",
            "application/grp",
        ] {
            assert!(!streams(kind), "{kind}");
        }
        let patterns = offered(&["text/*", "application/json", "*/*+json", "image/svg+xml"]);
        for kind in [
            "text/html",
            "text/plain",
            "application/json",
            "application/vnd.api+json",
            "image/svg+xml",
        ] {
            assert!(listed(&patterns, kind), "{kind}");
        }
        for kind in [
            "image/png",
            "application/zip",
            "application/jsonx",
            "textual/plain",
            "application/xml",
            "",
            "image/svg+xml; charset=utf-8",
        ] {
            assert!(!listed(&patterns, kind), "{kind}");
        }
        assert!(!listed(&[], "text/html"));
    }

    #[test]
    fn the_media_type_is_the_part_before_the_parameters_in_lower_case() {
        let kind = |text: &str| media_type(&http::HeaderValue::from_str(text).unwrap());
        assert_eq!(kind("TEXT/HTML; charset=utf-8"), Some("text/html".into()));
        assert_eq!(kind(" application/JSON "), Some("application/json".into()));
        assert_eq!(
            kind("application/vnd.api+json;profile=x"),
            Some("application/vnd.api+json".into())
        );
        assert_eq!(kind(";charset=x"), None);
        assert_eq!(kind(""), None);
        assert_eq!(
            media_type(&http::HeaderValue::from_bytes(&[0xff, 0xfe]).unwrap()),
            None
        );
    }
}
