//! agentgateway's ExtMcp wire protocol (`proto/ext_mcp.proto`, package
//! `agentgateway.dev.ext_mcp`, unchanged from agentgateway v1.3.0 through v1.7.0), as prost
//! messages written from the proto: field numbers and types are the proto's.

use prost_types::Struct;

/// The gRPC service's full name.
pub const SERVICE: &str = "agentgateway.dev.ext_mcp.ExtMcp";

/// A request phase check: an MCP call agentgateway is about to forward.
#[derive(Clone, PartialEq, prost::Message)]
pub struct McpRequest {
    /// Backend (target) names the call goes to, without agentgateway's multiplexing prefix:
    /// exactly one for single-target methods such as `tools/call`.
    #[prost(string, repeated, tag = "1")]
    pub service_names: Vec<String>,
    /// The JSON-RPC method.
    #[prost(string, tag = "2")]
    pub method: String,
    /// The processor's `metadata` CEL expressions, evaluated, one field per key.
    #[prost(message, optional, tag = "3")]
    pub metadata_context: Option<Struct>,
    /// The JSON-RPC `params`, as raw JSON.
    #[prost(bytes = "vec", optional, tag = "4")]
    pub mcp_request: Option<Vec<u8>>,
    /// The incoming HTTP request's headers.
    #[prost(message, repeated, tag = "5")]
    pub headers: Vec<McpHeader>,
}

/// A response phase check: a result agentgateway is about to return. JSON-RPC errors skip it.
#[derive(Clone, PartialEq, prost::Message)]
pub struct McpResponse {
    /// Backend (target) names, as in the request.
    #[prost(string, repeated, tag = "1")]
    pub service_names: Vec<String>,
    /// The JSON-RPC method.
    #[prost(string, tag = "2")]
    pub method: String,
    /// The processor's `metadata`, evaluated.
    #[prost(message, optional, tag = "3")]
    pub metadata_context: Option<Struct>,
    /// The JSON-RPC `result`, as raw JSON.
    #[prost(bytes = "vec", tag = "4")]
    pub mcp_response: Vec<u8>,
}

/// The answer to a request phase check.
#[derive(Clone, PartialEq, prost::Message)]
pub struct McpRequestResult {
    /// Pass, replace the params, or deny.
    #[prost(oneof = "Outcome", tags = "1, 2, 3")]
    pub result: Option<Outcome>,
    /// Changes to the upstream request's headers.
    #[prost(message, optional, tag = "4")]
    pub header_mutation: Option<HeaderMutation>,
    /// Values later policies read as CEL.
    #[prost(message, optional, tag = "5")]
    pub metadata: Option<Struct>,
}

/// The answer to a response phase check.
#[derive(Clone, PartialEq, prost::Message)]
pub struct McpResponseResult {
    /// Pass, replace the result, or deny.
    #[prost(oneof = "Outcome", tags = "1, 2, 3")]
    pub result: Option<Outcome>,
}

pub use outcome::Outcome;

// prost's derive adds undocumented methods to the enum.
#[allow(missing_docs)]
mod outcome {
    use super::{AuthorizationError, Pass};

    /// What a check decides: the proto's `oneof result`, the same in both phases.
    #[derive(Clone, PartialEq, prost::Oneof)]
    pub enum Outcome {
        /// Forward the message unchanged.
        #[prost(message, tag = "1")]
        Pass(Pass),
        /// Forward this JSON instead.
        #[prost(bytes, tag = "2")]
        Mutated(Vec<u8>),
        /// Refuse.
        #[prost(message, tag = "3")]
        Error(AuthorizationError),
    }
}

/// Header changes.
#[derive(Clone, PartialEq, prost::Message)]
pub struct HeaderMutation {
    /// Headers to set.
    #[prost(message, repeated, tag = "1")]
    pub set: Vec<McpHeader>,
    /// Headers to remove.
    #[prost(string, repeated, tag = "2")]
    pub remove: Vec<String>,
}

/// One HTTP header.
#[derive(Clone, PartialEq, prost::Message)]
pub struct McpHeader {
    /// Its name.
    #[prost(string, tag = "1")]
    pub key: String,
    /// Its value, as bytes.
    #[prost(bytes = "vec", tag = "2")]
    pub value: Vec<u8>,
}

/// Forward unchanged.
#[derive(Clone, PartialEq, prost::Message)]
pub struct Pass {}

/// A refusal.
#[derive(Clone, PartialEq, prost::Message)]
pub struct AuthorizationError {
    /// Why, as a [`Code`].
    #[prost(enumeration = "Code", tag = "1")]
    pub code: i32,
    /// The words the client gets: a tool error's text for `tools/call`, the JSON-RPC error's
    /// message otherwise.
    #[prost(string, tag = "2")]
    pub reason: String,
    /// The JSON-RPC error's `data`, as raw JSON (dropped for `tools/call`).
    #[prost(bytes = "vec", optional, tag = "3")]
    pub mcp_error: Option<Vec<u8>>,
}

/// Refusal codes. agentgateway turns `PermissionDenied` on `tools/call` into a tool result with
/// `isError`, and the others into JSON-RPC errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum Code {
    /// An internal error.
    Unknown = 0,
    /// Not allowed (-32001).
    PermissionDenied = 1,
    /// Over a limit (-32003).
    ResourceExhausted = 2,
    /// An invalid request.
    Invalid = 3,
}

#[cfg(test)]
mod tests {
    use prost::Message as _;

    use super::*;

    /// Bytes worked out by hand from the protobuf encoding rules for the proto's field numbers
    /// and types (key = field << 3 | wire type), so the attributes above match the proto.
    #[test]
    fn messages_encode_as_the_proto_says() {
        let request = McpRequest {
            service_names: vec!["web".to_owned()],
            method: "tools/call".to_owned(),
            metadata_context: None,
            mcp_request: Some(b"{}".to_vec()),
            headers: vec![McpHeader {
                key: "a".to_owned(),
                value: b"b".to_vec(),
            }],
        };
        assert_eq!(
            request.encode_to_vec(),
            [
                b"\x0a\x03web".as_slice(),
                b"\x12\x0atools/call",
                b"\x22\x02{}",
                b"\x2a\x06\x0a\x01a\x12\x01b",
            ]
            .concat()
        );
        let denied = McpRequestResult {
            result: Some(Outcome::Error(AuthorizationError {
                code: Code::PermissionDenied as i32,
                reason: "no".to_owned(),
                mcp_error: None,
            })),
            header_mutation: None,
            metadata: None,
        };
        assert_eq!(denied.encode_to_vec(), b"\x1a\x06\x08\x01\x12\x02no");
        let pass = McpResponseResult {
            result: Some(Outcome::Pass(Pass {})),
        };
        assert_eq!(pass.encode_to_vec(), b"\x0a\x00");
        let back = McpResponse::decode(
            [
                b"\x0a\x03web".as_slice(),
                b"\x12\x0atools/call",
                b"\x22\x02{}",
            ]
            .concat()
            .as_slice(),
        )
        .unwrap();
        assert_eq!(back.service_names, ["web"]);
        assert_eq!(back.mcp_response, b"{}");
    }
}
