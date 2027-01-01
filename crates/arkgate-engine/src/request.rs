// contract

use std::net::IpAddr;

/// A read-only view of one request, built by the proxy adapter.
///
/// The adapter fills `path` with the output of [`crate::normalize::path`] and
/// keeps the original in `raw_path`. Header names are lowercase.
#[derive(Debug, Clone)]
pub struct RequestView<'a> {
    pub method: &'a str,
    pub host: &'a str,
    pub path: &'a str,
    pub raw_path: &'a str,
    /// The query string as received, without the question mark.
    pub raw_query: Option<&'a str>,
    /// The protocol of the request line, such as `HTTP/1.1`.
    pub protocol: &'a str,
    /// Query pairs after one percent-decoding pass, duplicates preserved in order.
    pub query: &'a [(String, String)],
    /// Header pairs with lowercase names, duplicates preserved in order.
    pub headers: &'a [(String, String)],
    pub client: ClientIdentity<'a>,
    pub body: BodyView<'a>,
}

/// Who sent the request, as resolved from a verified ingress peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientIdentity<'a> {
    pub ip: IpAddr,
    /// Name of the trusted ingress that matched, if any.
    pub ingress: Option<&'a str>,
    /// ISO 3166-1 alpha-2 country code in uppercase, if known.
    pub country: Option<&'a str>,
    pub asn: Option<u32>,
}

/// The request body as seen by the engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyView<'a> {
    /// The request has no body, or the route does not inspect bodies.
    Absent,
    /// The buffered body and its declared media type without parameters.
    Bytes {
        content_type: &'a str,
        data: &'a [u8],
    },
    /// The body exceeded the route limit and was not buffered.
    Oversize,
}

impl<'a> RequestView<'a> {
    /// Returns the first value of a header. `name` must be lowercase.
    pub fn header(&self, name: &str) -> Option<&'a str> {
        self.headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    /// Returns the first value of a query parameter.
    pub fn query_param(&self, name: &str) -> Option<&'a str> {
        self.query
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
}
