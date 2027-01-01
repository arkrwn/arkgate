//! The `grpc` block of a route (experimental).

use serde::{Deserialize, Serialize};

/// Makes a route a gRPC route: calls with `content-type: application/grpc`
/// over HTTP/2, whose messages are never read, only counted. The limits hold
/// for each direction of a call.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct Grpc {
    /// Largest message of a call, as the length prefix of the message says.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_message_bytes: Option<u64>,
    /// Largest sum of the messages that one side sends in one call.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_stream_bytes: Option<u64>,
    /// How long a call may take, as `"60s"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deadline: Option<String>,
}
