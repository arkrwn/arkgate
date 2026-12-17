//! A deadline for a whole request head and a limit on open connections.
//!
//! Pingora limits one read to 60 seconds, not the time until the head is
//! complete, so a client that sends one byte per second keeps its connection.
//! The wrapper in front of the HTTP proxy watches the reads of a request and
//! fails them when the head took longer than its deadline. It never parses the
//! request itself, so the parser and the strict check see the same bytes.

use crate::metrics::Metrics;
use pingora::{
    apps::ServerApp,
    protocols::{
        ALPN, GetProxyDigest, GetSocketDigest, GetTimingDigest, IO, Peek, Shutdown, SocketDigest,
        Ssl, Stream, TimingDigest, UniqueID,
        raw_connect::ProxyDigest,
        tls::{SslDigest, TlsRef},
    },
    server::ShutdownWatch,
};
use std::{
    io,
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

/// The connection preface of HTTP/2. It has no textual request head.
const H2: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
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
    /// The head was parsed, or this is HTTP/2.
    done: AtomicBool,
    /// The first bytes, to tell HTTP/2 from HTTP/1. None once it cannot be H2.
    prefix: Mutex<Option<Vec<u8>>>,
}

impl Clock {
    fn new(head: Duration) -> Self {
        Self {
            start: Mutex::new(None),
            head,
            done: AtomicBool::new(false),
            prefix: Mutex::new(Some(Vec::new())),
        }
    }

    fn done(&self) {
        self.done.store(true, Ordering::Relaxed);
    }

    fn finished(&self) -> bool {
        self.done.load(Ordering::Relaxed)
    }

    /// Records bytes from the client and returns the deadline of the head.
    fn saw(&self, bytes: &[u8]) -> Instant {
        let started = {
            let mut start = self.start.lock().unwrap_or_else(|error| error.into_inner());
            *start.get_or_insert_with(Instant::now)
        };
        {
            let mut prefix = self
                .prefix
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            if let Some(collected) = prefix.as_mut() {
                let room = H2.len().saturating_sub(collected.len());
                collected.extend_from_slice(&bytes[..bytes.len().min(room)]);
                if !H2.starts_with(collected) {
                    *prefix = None;
                } else if collected.len() == H2.len() {
                    self.done();
                }
            }
        }
        started + self.head
    }
}

/// The stream with the deadline of the request head.
#[derive(Debug)]
struct Timed {
    inner: Box<dyn IO>,
    clock: Arc<Clock>,
    timer: Option<Pin<Box<Sleep>>>,
    answered: bool,
}

impl AsyncRead for Timed {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if !this.clock.finished()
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
        let before = buf.filled().len();
        let result = Pin::new(&mut this.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &result {
            let fresh = buf.filled()[before..].to_vec();
            if !fresh.is_empty() && !this.clock.finished() {
                let deadline = this.clock.saw(&fresh);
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
        Pin::new(&mut self.as_mut().get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.as_mut().get_mut().inner).poll_flush(cx)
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
    open: AtomicUsize,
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
            open: AtomicUsize::new(0),
            metrics,
        }
    }
}

/// Counts one connection while it is served.
struct Slot<A>(Arc<HeadLimit<A>>);
impl<A> Drop for Slot<A> {
    fn drop(&mut self) {
        self.0.open.fetch_sub(1, Ordering::Relaxed);
        self.0.metrics.connection(&self.0.listener, -1);
    }
}

#[async_trait::async_trait]
impl<A: ServerApp + Send + Sync + 'static> ServerApp for HeadLimit<A> {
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
        let _slot = Slot(self.clone());
        let clock = Arc::new(Clock::new(self.head));
        let timed: Stream = Box::new(Timed {
            inner: stream,
            clock: clock.clone(),
            timer: None,
            answered: false,
        });
        let mut watch = shutdown.clone();
        let stopping = async move {
            while !*watch.borrow() {
                if watch.changed().await.is_err() {
                    break;
                }
            }
        };
        let served = CLOCK.scope(clock, self.inner.process_new(timed, shutdown));
        tokio::select! {
            _ = stopping => None,
            served = served => served,
        }
    }
}
