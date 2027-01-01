//! A deadline for a whole request head and a limit on open connections.
//!
//! Pingora limits one read to 60 seconds, not the time until the head is
//! complete, so a client that sends one byte per second keeps its connection.
//! The wrapper in front of the HTTP proxy watches the reads of a request and
//! fails them when the head took longer than its deadline. It never parses the
//! request itself, so the parser and the strict check see the same bytes.
//!
//! One wrapper stays on a connection for its whole life. Pingora serves all
//! HTTP/1 requests of a connection inside one call, so the loop over the
//! requests is here instead: each request gets a clock of its own, and the
//! connection slot is held until the connection is gone.

use crate::metrics::Metrics;
use pingora::{
    apps::{HttpPersistentSettings, HttpServerApp, ServerApp},
    protocols::{
        ALPN, GetProxyDigest, GetSocketDigest, GetTimingDigest, IO, Peek, Shutdown, SocketDigest,
        Ssl, Stream, TimingDigest, UniqueID,
        http::ServerSession,
        raw_connect::ProxyDigest,
        tls::{SslDigest, TlsRef},
    },
    server::ShutdownWatch,
};
use std::{
    collections::{BTreeMap, HashMap},
    fmt, io,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    time::{Sleep, sleep_until},
};

/// Seconds that Pingora waits for the next request of a connection.
const KEEPALIVE: u64 = 60;

/// The answer to a head that came too late.
const TIMEOUT: &[u8] =
    b"HTTP/1.1 408 Request Timeout\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";

tokio::task_local! {
    /// The clock of the request that this task serves.
    static CLOCK: Arc<Clock>;
}

/// Marks the request head as parsed for the deadline of this task. The proxy
/// calls it from its earliest request filter.
pub fn head_done() {
    if let Ok(clock) = CLOCK.try_with(|clock| clock.clone()) {
        clock.done();
    }
}

/// When the head of one request started and when it must be complete.
#[derive(Debug)]
struct Clock {
    /// When the first byte came. Until then the usual idle wait applies.
    start: Mutex<Option<Instant>>,
    head: Duration,
    /// The head was parsed.
    done: AtomicBool,
}

impl Clock {
    fn new(head: Duration) -> Self {
        Self {
            start: Mutex::new(None),
            head,
            done: AtomicBool::new(false),
        }
    }

    fn at(start: Instant, head: Duration) -> Self {
        Self {
            start: Mutex::new(Some(start)),
            head,
            done: AtomicBool::new(false),
        }
    }

    fn done(&self) {
        self.done.store(true, Ordering::Relaxed);
    }

    fn finished(&self) -> bool {
        self.done.load(Ordering::Relaxed)
    }

    /// Notes that bytes came and returns the deadline of the head.
    fn saw(&self) -> Instant {
        let mut start = self.start.lock().unwrap_or_else(|error| error.into_inner());
        *start.get_or_insert_with(Instant::now) + self.head
    }
}

/// Tracks request heads in the HTTP/2 frames of one connection. Normal frames
/// pass through unchanged. Only their boundaries and stream IDs are inspected.
struct H2 {
    head: Duration,
    preface: usize,
    header: [u8; 9],
    header_read: usize,
    remaining: usize,
    kind: u8,
    flags: u8,
    stream: u32,
    started: Instant,
    streams: HashMap<u32, Arc<Clock>>,
    deadlines: BTreeMap<(Instant, u32), ()>,
    /// Until when the client has to send its preface. Pingora waits for it
    /// without a limit, and a silent client would keep its place for ever.
    opening: Option<Instant>,
    /// Where the frames to the client stand, so that nothing is written
    /// into the middle of one.
    out_head: usize,
    out_length: usize,
    /// The frames up to the first request, for the shape of the
    /// connection, and where that shape is noted. `None` once
    /// the first request came, and on a connection that has no place for
    /// it.
    first: Option<(crate::shape::Opening, Arc<SslDigest>)>,
}

/// What is late on a connection.
#[derive(Debug, PartialEq)]
enum Late {
    Preface,
    Head(u32),
}

impl H2 {
    fn new(head: Duration) -> Self {
        Self {
            head,
            preface: 0,
            header: [0; 9],
            header_read: 0,
            remaining: 0,
            kind: 0,
            flags: 0,
            stream: 0,
            started: Instant::now(),
            streams: HashMap::new(),
            deadlines: BTreeMap::new(),
            opening: Some(Instant::now() + head),
            out_head: 0,
            out_length: 0,
            first: None,
        }
    }

    /// Also reads the frames with which the client opens the connection,
    /// when the TLS digest of the connection has a place for their shape.
    fn watching(mut self, digest: Option<Arc<SslDigest>>) -> Self {
        let noted = |digest: &Arc<SslDigest>| crate::shape::Connection::of(digest).is_some();
        self.first = digest
            .filter(noted)
            .map(|digest| (Default::default(), digest));
        self
    }

    fn next_deadline(&self) -> Option<Instant> {
        let head = self.deadlines.first_key_value().map(|(key, _)| key.0);
        match (self.opening, head) {
            (Some(opening), Some(head)) => Some(opening.min(head)),
            (opening, head) => opening.or(head),
        }
    }

    /// Follows the frames that go to the client.
    fn wrote(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            if self.out_head < 9 {
                if self.out_head < 3 {
                    self.out_length = (self.out_length << 8) | usize::from(byte);
                }
                self.out_head += 1;
            } else {
                self.out_length -= 1;
            }
            if self.out_head == 9 && self.out_length == 0 {
                self.out_head = 0;
            }
        }
    }

    /// No frame to the client is half written.
    fn between_frames(&self) -> bool {
        self.out_head == 0
    }

    fn start_clock(&mut self, stream: u32) {
        if self.streams.contains_key(&stream) {
            return;
        }
        let clock = Arc::new(Clock::at(self.started, self.head));
        self.deadlines
            .insert((self.started + self.head, stream), ());
        self.streams.insert(stream, clock);
    }

    fn finish_clock(&mut self, stream: u32) {
        if let Some(clock) = self.streams.remove(&stream) {
            clock.done();
            let start = clock
                .start
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .unwrap_or_else(Instant::now);
            self.deadlines.remove(&(start + self.head, stream));
        }
    }

    fn start_frame(&mut self) {
        match self.kind {
            0x1 => self.start_clock(self.stream),
            0x3 => self.finish_clock(self.stream),
            _ => {}
        }
    }

    fn end_frame(&mut self) {
        if matches!(self.kind, 0x1 | 0x9) && self.flags & 0x4 != 0 {
            self.finish_clock(self.stream);
        }
        self.header_read = 0;
        self.remaining = 0;
    }

    fn read(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            if self.preface < 24 {
                self.preface += 1;
                if self.preface == 24 {
                    self.opening = None;
                }
                continue;
            }
            if self.header_read == 0 {
                self.started = Instant::now();
            }
            if self.header_read < 9 {
                self.header[self.header_read] = byte;
                self.header_read += 1;
                if self.header_read == 9 {
                    self.remaining = (usize::from(self.header[0]) << 16)
                        | (usize::from(self.header[1]) << 8)
                        | usize::from(self.header[2]);
                    self.kind = self.header[3];
                    self.flags = self.header[4];
                    self.stream = u32::from_be_bytes([
                        self.header[5] & 0x7f,
                        self.header[6],
                        self.header[7],
                        self.header[8],
                    ]);
                    if let Some((opening, digest)) = self.first.as_mut()
                        && let Some(shape) =
                            opening.frame(self.kind, self.flags, self.stream, self.remaining)
                    {
                        if let Some(connection) = crate::shape::Connection::of(digest) {
                            connection.opened(shape);
                        }
                        self.first = None;
                    }
                    self.start_frame();
                    if self.remaining == 0 {
                        self.end_frame();
                    }
                }
                continue;
            }
            if let Some((opening, _)) = self.first.as_mut() {
                opening.byte(byte);
            }
            self.remaining -= 1;
            if self.remaining == 0 {
                self.end_frame();
            }
        }
    }

    fn expired(&mut self, now: Instant) -> Option<Late> {
        if self.opening.is_some_and(|opening| opening <= now) {
            self.opening = None;
            return Some(Late::Preface);
        }
        let (key, _) = self.deadlines.first_key_value()?;
        if key.0 > now {
            return None;
        }
        let ((_, stream), _) = self.deadlines.pop_first()?;
        self.streams.remove(&stream);
        Some(Late::Head(stream))
    }
}

/// Counts one connection while it is open.
struct Slot {
    open: Arc<AtomicUsize>,
    metrics: Metrics,
    listener: String,
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.open.fetch_sub(1, Ordering::Relaxed);
        self.metrics.connection(&self.listener, -1);
    }
}

/// The stream with the deadline of the request head.
struct Timed {
    inner: Box<dyn IO>,
    clock: Arc<Clock>,
    timer: Option<Pin<Box<Sleep>>>,
    timer_deadline: Option<Instant>,
    answered: bool,
    /// Something was written to the client, so the head was parsed and the
    /// deadline must not cut an upgraded or streaming connection.
    wrote: bool,
    h2: Option<H2>,
    /// A head of this HTTP/2 connection was late, and the connection ends.
    late: bool,
    metrics: Metrics,
    listener: String,
}

impl fmt::Debug for Timed {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Timed")
    }
}

impl Timed {
    fn reset_h2_timer(&mut self, cx: &mut Context<'_>) {
        let deadline = self.h2.as_ref().and_then(H2::next_deadline);
        if deadline != self.timer_deadline {
            self.timer_deadline = deadline;
            self.timer = deadline.map(|at| Box::pin(sleep_until(at.into())));
        }
        if let Some(timer) = self.timer.as_mut() {
            let _ = timer.as_mut().poll(cx);
        }
    }

    /// True when the preface or a head of this HTTP/2 connection is late.
    /// Reading and writing both ask, since the HTTP/2 code stops reading
    /// while it cannot write, and a client that reads nothing must not keep
    /// a late head alive that way.
    fn h2_late(&mut self, cx: &mut Context<'_>) -> bool {
        if self.late || self.h2.is_none() {
            return self.late;
        }
        self.reset_h2_timer(cx);
        let due = self
            .timer
            .as_mut()
            .is_some_and(|timer| timer.as_mut().poll(cx).is_ready());
        let Some(late) = self
            .h2
            .as_mut()
            .filter(|_| due)
            .and_then(|h2| h2.expired(Instant::now()))
        else {
            return false;
        };
        self.late = true;
        self.metrics.head_timeout(&self.listener);
        // Best effort. Before the preface there is no HTTP/2 to speak yet,
        // and inside a frame the bytes would be read as its content.
        if let Late::Head(stream) = late
            && self.h2.as_ref().is_some_and(H2::between_frames)
        {
            write_h2_goaway(&mut self.inner, cx, stream);
        }
        true
    }
}

fn write_h2_goaway(inner: &mut Box<dyn IO>, cx: &mut Context<'_>, stream: u32) {
    let last = stream.saturating_sub(1);
    let frame = [
        0,
        0,
        8,
        0x7,
        0,
        0,
        0,
        0,
        0,
        ((last >> 24) & 0xff) as u8,
        ((last >> 16) & 0xff) as u8,
        ((last >> 8) & 0xff) as u8,
        (last & 0xff) as u8,
        0,
        0,
        0,
        11,
    ];
    let mut written = 0;
    while written < frame.len() {
        match Pin::new(&mut *inner).poll_write(cx, &frame[written..]) {
            Poll::Ready(Ok(0)) | Poll::Ready(Err(_)) | Poll::Pending => break,
            Poll::Ready(Ok(count)) => written += count,
        }
    }
    let _ = Pin::new(&mut *inner).poll_flush(cx);
}

impl AsyncRead for Timed {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        let before = buf.filled().len();
        if this.h2.is_some() {
            if this.h2_late(cx) {
                return Poll::Ready(Err(io::ErrorKind::TimedOut.into()));
            }
        } else if !this.clock.finished()
            && !this.wrote
            && let Some(timer) = this.timer.as_mut()
            && timer.as_mut().poll(cx).is_ready()
        {
            if !this.answered {
                this.answered = true;
                // Pingora closes a broken downstream without an answer,
                // so the late head is answered here. Best effort only.
                let mut written = 0;
                while written < TIMEOUT.len() {
                    match Pin::new(&mut this.inner).poll_write(cx, &TIMEOUT[written..]) {
                        Poll::Ready(Ok(0)) | Poll::Ready(Err(_)) | Poll::Pending => break,
                        Poll::Ready(Ok(count)) => written += count,
                    }
                }
                let _ = Pin::new(&mut this.inner).poll_flush(cx);
            }
            return Poll::Ready(Err(io::ErrorKind::TimedOut.into()));
        }
        let result = Pin::new(&mut this.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &result {
            let filled = buf.filled();
            if this.h2.is_some() {
                if filled.len() > before {
                    this.h2.as_mut().unwrap().read(&filled[before..]);
                }
                this.reset_h2_timer(cx);
            } else if filled.len() > before && !this.clock.finished() {
                // No copy: the clock only needs to know that a byte came.
                let deadline = this.clock.saw();
                if this.timer.is_none() {
                    this.timer = Some(Box::pin(sleep_until(deadline.into())));
                    if let Some(timer) = this.timer.as_mut() {
                        let _ = timer.as_mut().poll(cx);
                    }
                }
            }
        }
        result
    }
}

impl AsyncWrite for Timed {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();
        if this.h2_late(cx) {
            return Poll::Ready(Err(io::ErrorKind::TimedOut.into()));
        }
        let result = Pin::new(&mut this.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(count)) = &result
            && *count > 0
        {
            this.wrote = true;
            if let Some(h2) = this.h2.as_mut() {
                h2.wrote(&buf[..*count]);
            }
        }
        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if this.h2_late(cx) {
            return Poll::Ready(Err(io::ErrorKind::TimedOut.into()));
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.as_mut().get_mut().inner).poll_shutdown(cx)
    }
}

#[async_trait::async_trait]
impl Shutdown for Timed {
    async fn shutdown(&mut self) {
        self.inner.shutdown().await
    }
}

impl UniqueID for Timed {
    fn id(&self) -> pingora::protocols::UniqueIDType {
        self.inner.id()
    }
}

impl Ssl for Timed {
    fn get_ssl(&self) -> Option<&TlsRef> {
        self.inner.get_ssl()
    }
    fn get_ssl_digest(&self) -> Option<Arc<SslDigest>> {
        self.inner.get_ssl_digest()
    }
    fn selected_alpn_proto(&self) -> Option<ALPN> {
        self.inner.selected_alpn_proto()
    }
}

#[async_trait::async_trait]
impl Peek for Timed {
    async fn try_peek(&mut self, buf: &mut [u8]) -> io::Result<bool> {
        self.inner.try_peek(buf).await
    }
}

impl GetTimingDigest for Timed {
    fn get_timing_digest(&self) -> Vec<Option<TimingDigest>> {
        self.inner.get_timing_digest()
    }
    fn get_read_pending_time(&self) -> Duration {
        self.inner.get_read_pending_time()
    }
    fn get_write_pending_time(&self) -> Duration {
        self.inner.get_write_pending_time()
    }
}

impl GetProxyDigest for Timed {
    fn get_proxy_digest(&self) -> Option<Arc<ProxyDigest>> {
        self.inner.get_proxy_digest()
    }
    fn set_proxy_digest(&mut self, digest: ProxyDigest) {
        self.inner.set_proxy_digest(digest)
    }
}

impl GetSocketDigest for Timed {
    fn get_socket_digest(&self) -> Option<Arc<SocketDigest>> {
        self.inner.get_socket_digest()
    }
    fn set_socket_digest(&mut self, digest: SocketDigest) {
        self.inner.set_socket_digest(digest)
    }
}

/// Wraps an application and limits the time to read a whole request head and
/// the number of connections that are served at the same time.
pub struct HeadLimit<A> {
    inner: Arc<A>,
    /// Label of the metrics of this listener.
    listener: String,
    /// Time from the first byte of a request to the end of its head.
    head: Duration,
    /// Most connections at the same time, or zero for no limit.
    limit: usize,
    open: Arc<AtomicUsize>,
    metrics: Metrics,
}

impl<A> HeadLimit<A> {
    pub fn new(
        inner: Arc<A>,
        listener: String,
        head: Duration,
        limit: usize,
        metrics: Metrics,
    ) -> Self {
        Self {
            inner,
            listener,
            head,
            limit,
            open: Arc::new(AtomicUsize::new(0)),
            metrics,
        }
    }
}

#[async_trait::async_trait]
impl<A: HttpServerApp + Send + Sync + 'static> ServerApp for HeadLimit<A> {
    async fn process_new(
        self: &Arc<Self>,
        stream: Stream,
        shutdown: &ShutdownWatch,
    ) -> Option<Stream> {
        let open = self.open.fetch_add(1, Ordering::Relaxed) + 1;
        if self.limit > 0 && open > self.limit {
            self.open.fetch_sub(1, Ordering::Relaxed);
            self.metrics.refused(&self.listener);
            return None;
        }
        self.metrics.connection(&self.listener, 1);
        // One slot for the whole connection, also between its requests.
        let _slot = Slot {
            open: self.open.clone(),
            metrics: self.metrics.clone(),
            listener: self.listener.clone(),
        };
        // One wrapper for the whole connection. Pingora returns the stream
        // after every request of a kept-alive connection, so the requests are
        // driven here in a loop, each with its own clock.
        let h2 = matches!(stream.selected_alpn_proto(), Some(ALPN::H2))
            .then(|| H2::new(self.head).watching(stream.get_ssl_digest()));
        let options = self.inner.server_options();
        let other = options.is_some_and(|options| options.h2c || options.force_custom)
            || matches!(
                stream.selected_alpn_proto(),
                Some(ALPN::H2 | ALPN::Custom(_))
            );
        let reuses = options.and_then(|options| options.keepalive_request_limit);
        let clock = Arc::new(Clock::new(self.head));
        let mut timed = Timed {
            inner: stream,
            clock: clock.clone(),
            timer: None,
            timer_deadline: None,
            answered: false,
            wrote: false,
            h2,
            late: false,
            metrics: self.metrics.clone(),
            listener: self.listener.clone(),
        };
        if other {
            // Not HTTP/1: Pingora drives the connection, and the clock is
            // that of its first bytes.
            let served = ServerApp::process_new(&self.inner, Box::new(timed), shutdown);
            return CLOCK.scope(clock, served).await;
        }
        // The loop over the requests of a kept-alive connection, as Pingora
        // has it, so that every request starts with a new clock.
        let mut kept = None;
        let mut first = true;
        loop {
            let clock = Arc::new(Clock::new(self.head));
            timed.clock = clock.clone();
            timed.timer = None;
            timed.timer_deadline = None;
            timed.answered = false;
            timed.wrote = false;
            let mut session = ServerSession::new_http1(Box::new(timed));
            if first {
                // No new requests on a connection of a service that stops.
                let stops = *shutdown.borrow();
                session.set_keepalive((!stops).then_some(KEEPALIVE));
                session.set_keepalive_reuses_remaining(reuses);
                first = false;
            } else if let Some(kept) = kept.take() {
                HttpPersistentSettings::apply_to_session(kept, &mut session);
            }
            let served = self.inner.process_new_http(session, shutdown);
            let (stream, settings) = CLOCK.scope(clock, served).await?.consume();
            kept = settings;
            timed = match stream.into_any().downcast::<Timed>() {
                Ok(timed) => *timed,
                // The stream that comes back is the one that went in.
                Err(_) => return None,
            };
        }
    }

    async fn cleanup(&self) {
        self.inner.http_cleanup().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::poll_fn;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

    const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    const HEAD: Duration = Duration::from_millis(80);

    /// The stream of a proxy with HTTP/2, and the side of the client. The
    /// client side takes `room` bytes before a write has to wait.
    fn pair(room: usize) -> (Timed, DuplexStream, Metrics) {
        let (ours, theirs) = tokio::io::duplex(room);
        let metrics = Metrics::new().unwrap();
        let timed = Timed {
            inner: Box::new(ours),
            clock: Arc::new(Clock::new(HEAD)),
            timer: None,
            timer_deadline: None,
            answered: false,
            wrote: false,
            h2: Some(H2::new(HEAD)),
            late: false,
            metrics: metrics.clone(),
            listener: "test".into(),
        };
        (timed, theirs, metrics)
    }

    fn late(metrics: &Metrics) -> bool {
        let text = String::from_utf8(metrics.render().unwrap()).unwrap();
        text.contains("arkgate_head_timeout_total{listener=\"test\"} 1")
    }

    #[tokio::test]
    async fn a_client_that_sends_no_preface_is_late() {
        for sent in [&b""[..], &PREFACE[..10]] {
            let (mut timed, mut client, metrics) = pair(1024);
            client.write_all(sent).await.unwrap();
            let started = Instant::now();
            let mut buf = [0u8; 64];
            let error = loop {
                match timed.read(&mut buf).await {
                    Ok(_) => continue,
                    Err(error) => break error,
                }
            };
            assert_eq!(error.kind(), io::ErrorKind::TimedOut);
            assert!(started.elapsed() >= HEAD);
            assert!(late(&metrics));
            // Nothing is written to a client that does not speak HTTP/2 yet.
            drop(timed);
            let mut rest = Vec::new();
            client.read_to_end(&mut rest).await.unwrap();
            assert!(rest.is_empty());
        }
    }

    #[tokio::test]
    async fn a_complete_preface_ends_the_first_deadline() {
        let (mut timed, mut client, metrics) = pair(1024);
        client.write_all(PREFACE).await.unwrap();
        let mut buf = [0u8; 64];
        assert_eq!(timed.read(&mut buf).await.unwrap(), PREFACE.len());
        let wait = tokio::time::timeout(HEAD * 3, timed.read(&mut buf)).await;
        assert!(wait.is_err(), "the connection is only idle now");
        assert!(!late(&metrics));
    }

    #[tokio::test]
    async fn a_late_head_ends_a_connection_that_only_writes() {
        // The client takes eight bytes and reads nothing after that, so the
        // proxy cannot write and the HTTP/2 code stops reading.
        let (mut timed, mut client, metrics) = pair(8);
        // The room is as small in the other direction, so the client
        // writes while the proxy reads.
        let sending = tokio::spawn(async move {
            client.write_all(PREFACE).await.unwrap();
            // The start of a HEADERS frame of stream 1 without its end.
            let head = [0, 0, 32, 0x1, 0x4, 0, 0, 0, 1, 0x82];
            client.write_all(&head).await.unwrap();
            client
        });
        let mut buf = [0u8; 64];
        let mut read = 0;
        while read < PREFACE.len() + 10 {
            read += timed.read(&mut buf).await.unwrap();
        }
        let mut client = sending.await.unwrap();
        // A DATA frame of 64 bytes for another stream: its head and a part.
        let frame = [0, 0, 64, 0x0, 0, 0, 0, 0, 3];
        timed.write_all(&frame[..8]).await.unwrap();
        tokio::time::sleep(HEAD * 2).await;
        let written = poll_fn(|cx| Pin::new(&mut timed).poll_write(cx, &frame[8..])).await;
        assert_eq!(written.unwrap_err().kind(), io::ErrorKind::TimedOut);
        let flushed = poll_fn(|cx| Pin::new(&mut timed).poll_flush(cx)).await;
        assert_eq!(flushed.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert!(late(&metrics));
        // Inside a frame no GOAWAY is written: the client gets the eight
        // bytes of the frame and nothing else.
        drop(timed);
        let mut rest = Vec::new();
        client.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, frame[..8]);
    }

    #[tokio::test]
    async fn a_late_head_gets_goaway_between_frames() {
        let (mut timed, mut client, _) = pair(1024);
        client.write_all(PREFACE).await.unwrap();
        client
            .write_all(&[0, 0, 32, 0x1, 0x4, 0, 0, 0, 1, 0x82])
            .await
            .unwrap();
        // A complete frame went to the client before: empty SETTINGS.
        timed
            .write_all(&[0, 0, 0, 0x4, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        let mut buf = [0u8; 64];
        let error = loop {
            match timed.read(&mut buf).await {
                Ok(_) => continue,
                Err(error) => break error,
            }
        };
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        drop(timed);
        let mut rest = Vec::new();
        client.read_to_end(&mut rest).await.unwrap();
        // GOAWAY, last stream 0, ENHANCE_YOUR_CALM.
        assert_eq!(
            rest[9..],
            [0, 0, 8, 0x7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 11]
        );
    }

    #[test]
    fn frames_to_the_client_are_followed() {
        let mut h2 = H2::new(HEAD);
        assert!(h2.between_frames());
        h2.wrote(&[0, 0, 2, 0x0, 0, 0, 0]);
        assert!(!h2.between_frames());
        h2.wrote(&[0, 1, 7]);
        assert!(!h2.between_frames());
        h2.wrote(&[7, 0, 0, 0]);
        assert!(!h2.between_frames(), "the next frame started");
        h2.wrote(&[0x4, 0, 0, 0, 0, 0]);
        assert!(h2.between_frames());
    }
}
