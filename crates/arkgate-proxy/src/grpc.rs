//! gRPC routes (experimental). A route with a `grpc` block carries
//! calls over HTTP/2 to an upstream that speaks HTTP/2. The proxy never reads
//! a message: it reads the five bytes before each message, to count them, and
//! nothing else of the body. Every head check, rate limit, JWT check and
//! sequence flow step of the route runs as for any request.
//!
//! When the proxy refuses a call, the client gets what a gRPC client reads:
//! HTTP status 200 with a `grpc-status` in the header of an answer that has no
//! body (a Trailers-Only answer), mapped from the status that the decision
//! has, see [`code`]. The text in `grpc-message` is fixed for each status and
//! says nothing of the reason.

use arkgate_engine::{Engine, ir::GrpcRoute};
use pingora::{
    Error, ErrorType, Result,
    http::{RequestHeader, ResponseHeader},
    proxy::Session,
};
use std::time::{Duration, Instant};

pub const REASON_BAD_CALL: &str = "GRPC_BAD_CALL";
pub const REASON_FRAME: &str = "GRPC_BAD_FRAME";
pub const REASON_MESSAGE: &str = "GRPC_MESSAGE_TOO_LARGE";
pub const REASON_STREAM: &str = "GRPC_STREAM_TOO_LARGE";
pub const REASON_DEADLINE: &str = "GRPC_DEADLINE";

/// The `grpc` block of the route that the request matched.
pub fn route<'a>(engine: &'a Engine, id: Option<&str>) -> Option<&'a GrpcRoute> {
    engine
        .policy()
        .routes
        .iter()
        .find(|route| Some(route.id.as_str()) == id)
        .and_then(|route| route.grpc.as_ref())
}

/// Whether a content type is gRPC: `application/grpc`, or that with a suffix
/// that names the encoding of the messages, `+proto` or `+json`. Parameters
/// are ignored. Nothing else is, such as `application/grpc-web`.
fn is_grpc_type(value: &[u8]) -> bool {
    let media = value
        .split(|b| *b == b';')
        .next()
        .unwrap_or(&[])
        .trim_ascii();
    let media = media.to_ascii_lowercase();
    media == b"application/grpc" || media.starts_with(b"application/grpc+")
}

/// A call has the method POST and a gRPC content type, once.
pub fn is_call(request: &RequestHeader) -> bool {
    if request.method != http::Method::POST {
        return false;
    }
    let mut types = request.headers.get_all(http::header::CONTENT_TYPE).iter();
    matches!((types.next(), types.next()), (Some(value), None) if is_grpc_type(value.as_bytes()))
}

/// The gRPC status that stands for the status of a decision of the proxy.
pub fn code(http: u16) -> u8 {
    match http {
        400 | 415 => 3,
        401 => 16,
        403 => 7,
        404 | 405 | 501 => 12,
        408 | 504 => 4,
        413 | 429 | 431 => 8,
        500 => 13,
        502 | 503 => 14,
        _ => 2,
    }
}

fn message(code: u8) -> &'static str {
    match code {
        3 => "invalid call",
        4 => "deadline exceeded",
        7 => "permission denied",
        8 => "resource exhausted",
        12 => "unimplemented",
        13 => "internal error",
        14 => "unavailable",
        16 => "unauthenticated",
        _ => "unknown",
    }
}

/// Answers a call with a status of the proxy: HTTP 200, `content-type:
/// application/grpc`, `grpc-status` and `grpc-message` in one header that ends
/// the answer. `http` is the status that the decision has.
pub async fn refuse(s: &mut Session, http: u16) -> Result<()> {
    refuse_with(s, code(http)).await
}

async fn refuse_with(s: &mut Session, code: u8) -> Result<()> {
    let mut header = ResponseHeader::build(200, Some(4))?;
    header.insert_header("content-type", "application/grpc")?;
    header.insert_header("grpc-status", code.to_string())?;
    header.insert_header("grpc-message", message(code))?;
    crate::trace::stamp(s, &mut header);
    s.write_response_header(Box::new(header), true).await
}

/// Whether the request of this session is a call on a gRPC route that a
/// refusal has to answer as a call.
pub fn answers_as_call(s: &Session, engine: &Engine, route_id: Option<&str>) -> bool {
    route(engine, route_id).is_some() && is_call(s.req_header())
}

/// One side of a call: the five bytes before each message are read, the
/// message itself is counted and let go.
#[derive(Default)]
struct Lane {
    total: u64,
    prefix: [u8; 5],
    have: usize,
    left: u64,
}

/// What a lane or the clock refuses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// A compression flag that is neither 0 nor 1.
    Frame,
    Message,
    Stream,
    Deadline,
}

impl Fault {
    pub fn reason(self) -> &'static str {
        match self {
            Fault::Frame => REASON_FRAME,
            Fault::Message => REASON_MESSAGE,
            Fault::Stream => REASON_STREAM,
            Fault::Deadline => REASON_DEADLINE,
        }
    }

    /// The gRPC status of the answer, when the proxy can still give one.
    pub fn status(self) -> u8 {
        match self {
            Fault::Frame => 3,
            Fault::Message | Fault::Stream => 8,
            Fault::Deadline => 4,
        }
    }
}

impl Lane {
    fn feed(&mut self, mut data: &[u8], limits: &GrpcRoute) -> std::result::Result<(), Fault> {
        self.total = self.total.saturating_add(data.len() as u64);
        if self.total > limits.max_stream_bytes {
            return Err(Fault::Stream);
        }
        while !data.is_empty() {
            if self.left > 0 {
                let take =
                    usize::try_from(self.left).map_or(data.len(), |left| left.min(data.len()));
                self.left -= take as u64;
                data = data.get(take..).unwrap_or(&[]);
                continue;
            }
            let take = (self.prefix.len() - self.have).min(data.len());
            let (head, rest) = data.split_at(take);
            if let Some(slot) = self.prefix.get_mut(self.have..self.have + take) {
                slot.copy_from_slice(head);
            }
            self.have += take;
            data = rest;
            if self.have == self.prefix.len() {
                self.have = 0;
                if self.prefix[0] > 1 {
                    return Err(Fault::Frame);
                }
                let length = u32::from_be_bytes([
                    self.prefix[1],
                    self.prefix[2],
                    self.prefix[3],
                    self.prefix[4],
                ]);
                if u64::from(length) > limits.max_message_bytes {
                    return Err(Fault::Message);
                }
                self.left = u64::from(length);
            }
        }
        Ok(())
    }
}

/// The meter of one call. It keeps 40 bytes, however long the call is.
pub struct Call {
    limits: GrpcRoute,
    started: Instant,
    up: Lane,
    down: Lane,
}

impl Call {
    pub fn new(limits: &GrpcRoute) -> Self {
        Self {
            limits: limits.clone(),
            started: Instant::now(),
            up: Lane::default(),
            down: Lane::default(),
        }
    }

    fn late(&self) -> bool {
        self.started.elapsed() > Duration::from_millis(self.limits.deadline_ms)
    }

    /// The bytes that the client sends.
    pub fn request(&mut self, data: &[u8]) -> std::result::Result<(), Fault> {
        if self.late() {
            return Err(Fault::Deadline);
        }
        self.up.feed(data, &self.limits)
    }

    /// The bytes that the upstream sends.
    pub fn response(&mut self, data: &[u8]) -> std::result::Result<(), Fault> {
        if self.late() {
            return Err(Fault::Deadline);
        }
        self.down.feed(data, &self.limits)
    }
}

/// A call that goes over a limit ends. The client gets the status of the limit
/// when no answer was written yet. Otherwise the stream is reset.
pub async fn stop(s: &mut Session, fault: Fault) -> Box<Error> {
    if s.response_written().is_none() {
        let _ = refuse_with(s, fault.status()).await;
    }
    Error::explain(
        ErrorType::Custom(fault.reason()),
        "gRPC call over its limits",
    )
}
