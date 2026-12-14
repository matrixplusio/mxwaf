//! The request as the engine sees it.

use std::net::IpAddr;

/// One HTTP request, as bytes.
///
/// Nothing here is decoded or normalised: an attacker chooses every byte, and
/// rules decide for themselves which decoding to apply before matching.
#[derive(Debug, Clone, Default)]
pub struct Request {
    pub method: Vec<u8>,
    /// The request target exactly as received, including the query string.
    /// Rules written against paths expect the origin form (`/path?query`).
    pub uri: Vec<u8>,
    /// For example `HTTP/1.1`.
    pub protocol: Vec<u8>,
    /// In the order received; repeated names are kept as separate entries.
    pub headers: Vec<(Vec<u8>, Vec<u8>)>,
    pub body: Vec<u8>,
    /// The caller cut the body off at its inspection limit: `body` is only
    /// the beginning of what the backend will receive. Must be set whenever
    /// that is the case, or the uninspected rest passes without a trace.
    pub body_truncated: bool,
    /// The address the connection came from. Leave it out only when it is
    /// truly unknown: a rule that tests the address has nothing to test then,
    /// which also holds for a rule that denies everything outside a list.
    pub remote_addr: Option<IpAddr>,
}

impl Request {
    /// The same request with its body left out, for an inspection to keep
    /// once the body is no longer needed
    /// ([`crate::ResponseInspection::release_request_body`]).
    pub fn without_body(&self) -> Request {
        Request {
            method: self.method.clone(),
            uri: self.uri.clone(),
            protocol: self.protocol.clone(),
            headers: self.headers.clone(),
            body: Vec::new(),
            body_truncated: self.body_truncated,
            remote_addr: self.remote_addr,
        }
    }
}

/// The response a backend returned, as bytes.
#[derive(Debug, Clone, Default)]
pub struct Response {
    pub status: u16,
    /// For example `HTTP/1.1`.
    pub protocol: Vec<u8>,
    pub headers: Vec<(Vec<u8>, Vec<u8>)>,
    /// What rules may look at. Leave it empty where response bodies are not
    /// inspected; pass it uncompressed where they are.
    pub body: Vec<u8>,
    /// `body` is only the beginning of what the client will receive.
    pub body_truncated: bool,
}
