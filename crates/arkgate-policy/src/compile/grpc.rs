//! The `grpc` block of a route. Everything here is a check of
//! text that an operator wrote. The proxy trusts what this lets through.

use arkgate_config::model as m;
use arkgate_engine::ir;

use super::Compiler;

/// What a policy that does not say gets, and the most that it may ask for.
const MESSAGE: (u64, u64) = (4 << 20, 16 << 20);
const STREAM: (u64, u64) = (64 << 20, 1 << 30);
const DEADLINE: (u64, u64) = (60_000, 3_600_000);

impl Compiler<'_> {
    /// Validates the `grpc` block of a route. A gRPC route is a route that
    /// forwards one call to one upstream: it takes only the POST method, and it
    /// has none of the settings that read or hold a body.
    pub(super) fn grpc(&mut self, route: &m::Route, location: &str) -> Option<ir::GrpcRoute> {
        let grpc = route.grpc.as_ref()?;
        let at = format!("{location}.grpc");
        if route.matcher.methods.len() != 1
            || !route.matcher.methods[0].eq_ignore_ascii_case("POST")
        {
            self.error(&at, "a gRPC route matches the method POST and no other");
        }
        for (set, name) in [
            (route.body.is_some(), "body"),
            (route.crs.is_some(), "crs"),
            (route.transform_response.is_some(), "transform-response"),
            (route.cache_response.is_some(), "cache-response"),
            (route.aggregate_response.is_some(), "aggregate-response"),
            (route.ws_message.is_some(), "ws-message"),
        ] {
            if set {
                self.error(
                    &at,
                    format!("a gRPC route has no `{name}`: its messages are not read"),
                );
            }
        }
        let message = grpc.max_message_bytes.unwrap_or(MESSAGE.0);
        if !(1..=MESSAGE.1).contains(&message) {
            self.error(
                &format!("{at}.max-message-bytes"),
                "must be between 1 and 16777216",
            );
        }
        let stream = grpc.max_stream_bytes.unwrap_or(STREAM.0);
        if !(1..=STREAM.1).contains(&stream) {
            self.error(
                &format!("{at}.max-stream-bytes"),
                "must be between 1 and 1073741824",
            );
        }
        if message > stream {
            self.error(&at, "a message is at most a stream");
        }
        let deadline = grpc.deadline.as_ref().map_or(DEADLINE.0, |text| {
            self.duration(text, &format!("{at}.deadline"))
        });
        if !(1_000..=DEADLINE.1).contains(&deadline) {
            self.error(&format!("{at}.deadline"), "must be between 1s and 1h");
        }
        Some(ir::GrpcRoute {
            max_message_bytes: message,
            max_stream_bytes: stream,
            deadline_ms: deadline,
        })
    }
}
