//! MCP messages as the gateway sees them: what a client sent, which era of the protocol it speaks,
//! what the gate must decide about it, and how results are changed on the way back.
//!
//! The gateway relays both eras unchanged in shape:
//! - **modern** (2026-07-28): stateless; every request carries its protocol version and the
//!   client's capabilities in `_meta`, and routing headers (`Mcp-Method`, `Mcp-Name`) that must
//!   match the body. A server asks the client for input by answering `input_required`, and the
//!   client retries with `inputResponses` and the `requestState` it was given (MRTR). Tasks are an
//!   extension: a server may answer with a task handle, polled with `tasks/get`.
//! - **legacy** (2025-11-25 and earlier): an `initialize` handshake starts a session named by the
//!   `Mcp-Session-Id` header, and the server sends its own requests (sampling, elicitation,
//!   roots) on SSE streams, which the client answers with POSTed responses.
//!
//! Everything here is a pure function of messages; `crate::server` does the I/O.

use std::collections::BTreeMap;

use base64::Engine as _;
use ring::hmac;
use sanitaire_broker::jwt;
use serde_json::{Map, Value, json};

/// The protocol version that made MCP stateless.
pub const MODERN_VERSION: &str = "2026-07-28";

/// `_meta` key of a modern request's protocol version.
pub const META_VERSION: &str = "io.modelcontextprotocol/protocolVersion";

/// `_meta` key of a modern request's client capabilities.
pub const META_CAPABILITIES: &str = "io.modelcontextprotocol/clientCapabilities";

/// The extension that lets a modern server answer with a task.
pub const TASKS_EXTENSION: &str = "io.modelcontextprotocol/tasks";

/// The gateway's own `_meta` keys start with this. Servers may not set them.
pub const META_PREFIX: &str = "sanitaire/";

/// JSON-RPC error: the headers do not match the body (2026-07-28).
pub const HEADER_MISMATCH: i64 = -32020;

/// JSON-RPC error: invalid params.
pub const INVALID_PARAMS: i64 = -32602;

/// JSON-RPC error: the gateway refused the request.
pub const REFUSED: i64 = -32001;

/// How long a wrapped `requestState` may be used, in milliseconds.
pub const STATE_TTL_MS: u64 = 10 * 60 * 1000;

/// What a client sent.
#[derive(Debug, Clone, PartialEq)]
pub enum Message {
    /// A request, which gets a response.
    Request {
        /// Its id.
        id: Value,
        /// The method.
        method: String,
        /// The parameters, an object.
        params: Map<String, Value>,
    },
    /// A notification.
    Notification {
        /// The method.
        method: String,
    },
    /// A response to a request the server sent (legacy).
    Response {
        /// The id of the server's request.
        id: Value,
    },
}

impl Message {
    /// Parses one JSON-RPC message. Batches, which MCP no longer allows, and anything that is not
    /// a JSON-RPC 2.0 message are refused.
    ///
    /// # Errors
    /// Fails, with the reason, if `body` is not one JSON-RPC message.
    pub fn parse(body: &[u8]) -> Result<(Self, Value), String> {
        let value: Value =
            serde_json::from_slice(body).map_err(|error| format!("not JSON: {error}"))?;
        if value.is_array() {
            return Err("batches are not part of MCP".to_owned());
        }
        if value["jsonrpc"] != "2.0" {
            return Err("not a JSON-RPC 2.0 message".to_owned());
        }
        let id = value.get("id").cloned();
        if let Some(id) = &id
            && !(id.is_string() || id.is_i64() || id.is_u64())
        {
            return Err("a request id is a string or an integer".to_owned());
        }
        let message = match (value.get("method"), id) {
            (Some(Value::String(method)), Some(id)) => {
                let params = match value.get("params") {
                    None => Map::new(),
                    Some(Value::Object(params)) => params.clone(),
                    Some(_) => return Err("params must be an object".to_owned()),
                };
                Self::Request {
                    id,
                    method: method.clone(),
                    params,
                }
            }
            (Some(Value::String(method)), None) => Self::Notification {
                method: method.clone(),
            },
            (Some(_), _) => return Err("the method is not a string".to_owned()),
            (None, Some(id)) if value.get("result").is_some() || value.get("error").is_some() => {
                Self::Response { id }
            }
            (None, _) => return Err("neither a request, a notification nor a response".to_owned()),
        };
        Ok((message, value))
    }
}

/// Which era of MCP a request speaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Era {
    /// 2026-07-28 and later: stateless, versioned per request.
    Modern,
    /// 2025-11-25 and earlier: sessions after an `initialize` handshake.
    Legacy,
}

/// The era of a request: modern if it carries its protocol version in `_meta`.
#[must_use]
pub fn era(params: &Map<String, Value>) -> Era {
    if params
        .get("_meta")
        .and_then(|meta| meta.get(META_VERSION))
        .is_some()
    {
        Era::Modern
    } else {
        Era::Legacy
    }
}

/// What the gate must do with a request's method.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// The protocol's plumbing: discovery, listing, subscriptions, liveness. Relayed as is.
    Plumbing,
    /// A tool call: a gate decision on the tool, and its result labels the caller.
    Tool,
    /// A read of the server's data (`resources/read`, `prompts/get`, `completion/complete`): a
    /// gate decision on the server, and its result labels the caller.
    Read,
    /// A request about a task: allowed only to the caller that created the task.
    Task,
    /// Anything else, such as an extension's method: decided like a read.
    Other,
}

/// The kind of a request method.
#[must_use]
pub fn kind(method: &str) -> Kind {
    match method {
        "initialize"
        | "ping"
        | "server/discover"
        | "tools/list"
        | "resources/list"
        | "resources/templates/list"
        | "prompts/list"
        | "subscriptions/listen"
        | "logging/setLevel"
        | "resources/subscribe"
        | "resources/unsubscribe" => Kind::Plumbing,
        "tools/call" => Kind::Tool,
        "resources/read" | "prompts/get" | "completion/complete" => Kind::Read,
        method if method.starts_with("tasks/") => Kind::Task,
        _ => Kind::Other,
    }
}

/// The body value a modern request's `Mcp-Name` header must carry, if its method has one.
#[must_use]
pub fn name_of(method: &str, params: &Map<String, Value>) -> Option<String> {
    let field = match method {
        "tools/call" | "prompts/get" => "name",
        "resources/read" => "uri",
        "tasks/get" | "tasks/update" | "tasks/cancel" => "taskId",
        _ => return None,
    };
    params.get(field).and_then(Value::as_str).map(str::to_owned)
}

/// Decodes a header value that may use MCP's Base64 sentinel, `=?base64?…?=`.
///
/// # Errors
/// Fails if the value has invalid characters or invalid Base64.
pub fn decode_header(value: &str) -> Result<String, String> {
    if let Some(inner) = value
        .strip_prefix("=?base64?")
        .and_then(|rest| rest.strip_suffix("?="))
    {
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(inner)
            .map_err(|_| "invalid Base64 in a header".to_owned())?;
        return String::from_utf8(bytes)
            .map_err(|_| "a header decodes to invalid UTF-8".to_owned());
    }
    if !value.bytes().all(|byte| (0x20..0x7f).contains(&byte))
        || value.starts_with(' ')
        || value.ends_with(' ')
    {
        return Err("a header value has invalid characters".to_owned());
    }
    Ok(value.to_owned())
}

/// The routing headers of a request, as received.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Routing {
    /// `MCP-Protocol-Version`.
    pub version: Option<String>,
    /// `Mcp-Method`.
    pub method: Option<String>,
    /// `Mcp-Name`.
    pub name: Option<String>,
}

/// Checks a modern request's routing headers against its body, as a server must (2026-07-28):
/// the gate decides on the body, so a header that says something else must not reach anything
/// that routes on headers.
///
/// # Errors
/// Fails, with the message for a `HeaderMismatch` error, if a header is missing, malformed or
/// differs from the body.
pub fn check_routing(
    method: &str,
    params: &Map<String, Value>,
    routing: &Routing,
) -> Result<(), String> {
    let body_version = params
        .get("_meta")
        .and_then(|meta| meta.get(META_VERSION))
        .and_then(Value::as_str)
        .unwrap_or_default();
    match &routing.version {
        None => return Err("Header mismatch: MCP-Protocol-Version is missing".to_owned()),
        Some(version) if version != body_version => {
            return Err(format!(
                "Header mismatch: MCP-Protocol-Version header value '{version}' does not match body value '{body_version}'"
            ));
        }
        Some(_) => {}
    }
    match &routing.method {
        None => return Err("Header mismatch: Mcp-Method is missing".to_owned()),
        Some(header) if header != method => {
            return Err(format!(
                "Header mismatch: Mcp-Method header value '{header}' does not match body value '{method}'"
            ));
        }
        Some(_) => {}
    }
    if let Some(expected) = name_of(method, params) {
        let Some(header) = &routing.name else {
            return Err("Header mismatch: Mcp-Name is missing".to_owned());
        };
        let decoded = decode_header(header).map_err(|error| format!("Header mismatch: {error}"))?;
        if decoded != expected {
            return Err(format!(
                "Header mismatch: Mcp-Name header value '{decoded}' does not match body value '{expected}'"
            ));
        }
    }
    Ok(())
}

/// Whether a modern request declares the tasks extension, so its server may answer with a task.
#[must_use]
pub fn declares_tasks(params: &Map<String, Value>) -> bool {
    params
        .get("_meta")
        .and_then(|meta| meta.get(META_CAPABILITIES))
        .and_then(|capabilities| capabilities.get("extensions"))
        .and_then(|extensions| extensions.get(TASKS_EXTENSION))
        .is_some()
}

/// A JSON-RPC result.
#[must_use]
pub fn result(id: &Value, result: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "result": result })
}

/// A JSON-RPC error.
#[must_use]
pub fn error(id: &Value, code: i64, message: &str) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
}

/// A tool error result (`isError`): how a refused call comes back, so the model can carry on
/// with safe work.
#[must_use]
pub fn tool_error(era: Era, text: &str) -> Value {
    let mut result = json!({
        "content": [{ "type": "text", "text": text }],
        "isError": true,
    });
    if era == Era::Modern {
        result["resultType"] = json!("complete");
    }
    result
}

/// The kind of input an input request asks for: `elicitation`, `sampling` or `roots`.
#[must_use]
pub fn input_kind(method: &str) -> Option<&'static str> {
    match method {
        "elicitation/create" => Some("elicitation"),
        "sampling/createMessage" => Some("sampling"),
        "roots/list" => Some("roots"),
        _ => None,
    }
}

/// Whether input of this kind puts the server's words in front of the caller's model: sampling
/// does, by design, and so may a kind the gateway does not know. An elicitation is addressed to
/// the person using the client, and a roots request carries nothing from the server.
#[must_use]
pub fn reaches_model(kind: &str) -> bool {
    !matches!(kind, "elicitation" | "roots")
}

/// The kinds of input a set of input requests (`inputRequests`, keyed by id) asks for. A request
/// of any other kind is reported as `unknown`.
#[must_use]
pub fn input_kinds(requests: &Map<String, Value>) -> Vec<&'static str> {
    let mut kinds: Vec<&'static str> = requests
        .values()
        .map(|request| {
            request["method"]
                .as_str()
                .and_then(input_kind)
                .unwrap_or("unknown")
        })
        .collect();
    kinds.sort_unstable();
    kinds.dedup();
    kinds
}

/// Removes every gateway `_meta` key a server set on a result, so no server can forge the
/// gateway's labels, and returns whether any was removed.
pub fn strip_own_meta(result: &mut Value) -> bool {
    let Some(meta) = result.get_mut("_meta").and_then(Value::as_object_mut) else {
        return false;
    };
    let before = meta.len();
    meta.retain(|key, _| !key.starts_with(META_PREFIX));
    meta.len() != before
}

/// Attaches the label the gateway gave a result, under its own `_meta` key.
pub fn attach_label(result: &mut Value, label: Value) {
    if let Some(object) = result.as_object_mut() {
        let meta = object
            .entry("_meta")
            .or_insert_with(|| Value::Object(Map::new()));
        if let Some(meta) = meta.as_object_mut() {
            meta.insert(format!("{META_PREFIX}label"), label);
        }
    }
}

/// Keeps only the tools a caller may see in a `tools/list` result, and marks a modern result's
/// cache scope private: what one caller may see is not what another may.
pub fn filter_tools(result: &mut Value, visible: &dyn Fn(&str) -> bool, era: Era) {
    if let Some(tools) = result.get_mut("tools").and_then(Value::as_array_mut) {
        tools.retain(|tool| tool["name"].as_str().is_some_and(visible));
    }
    if era == Era::Modern && result.get("cacheScope").is_some() {
        result["cacheScope"] = json!("private");
    }
}

/// The names of the tools in a `tools/list` result.
#[must_use]
pub fn tool_names(result: &Value) -> Vec<String> {
    result["tools"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|tool| tool["name"].as_str())
        .filter(|name| crate::config::check_tool_name(name).is_ok())
        .map(str::to_owned)
        .collect()
}

/// What a `requestState` is bound to: the caller it was handed to, and the request it continues.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateBinding {
    /// The caller.
    pub caller: String,
    /// The server.
    pub server: String,
    /// The method of the request.
    pub method: String,
    /// A digest of the request's parameters, without the fields a retry adds.
    pub digest: String,
}

impl StateBinding {
    /// The binding of a request.
    ///
    /// # Errors
    /// Fails if the parameters cannot be canonicalized.
    pub fn of(
        caller: &str,
        server: &str,
        method: &str,
        params: &Map<String, Value>,
    ) -> Result<Self, String> {
        let mut core = params.clone();
        for field in ["_meta", "inputResponses", "requestState"] {
            core.remove(field);
        }
        let canonical = sanitaire_kernel::evidence::canonical_json(&Value::Object(core))
            .map_err(|error| error.to_string())?;
        Ok(Self {
            caller: caller.to_owned(),
            server: server.to_owned(),
            method: method.to_owned(),
            digest: sanitaire_kernel::evidence::sha256_hex(canonical.as_bytes()),
        })
    }
}

/// Wraps a server's `requestState` so that it comes back only from the caller it was handed to,
/// for the same request, before it expires: the state is opaque to the client and may carry the
/// server's authority, so possession alone must not let anyone else resume the request.
///
/// # Errors
/// Fails if the envelope cannot be built.
pub fn wrap_state(
    key: &hmac::Key,
    binding: &StateBinding,
    state: &str,
    now_ms: u64,
) -> Result<String, String> {
    let payload = json!({
        "c": binding.caller,
        "s": binding.server,
        "m": binding.method,
        "d": binding.digest,
        "e": now_ms + STATE_TTL_MS,
        "r": state,
    })
    .to_string();
    let payload = jwt::encode(payload.as_bytes());
    let tag = hmac::sign(key, payload.as_bytes());
    Ok(format!("sgw1.{payload}.{}", jwt::encode(tag.as_ref())))
}

/// Unwraps a `requestState` the gateway wrapped, checking it against the request that brought it
/// back. Returns the server's own state.
///
/// # Errors
/// Fails, with the reason, if it was not wrapped by this gateway, was changed, has expired, or
/// was handed to another caller or for another request.
pub fn unwrap_state(
    key: &hmac::Key,
    binding: &StateBinding,
    wrapped: &str,
    now_ms: u64,
) -> Result<String, String> {
    let mut parts = wrapped.split('.');
    let (Some("sgw1"), Some(payload), Some(tag), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err("the requestState was not issued by this gateway".to_owned());
    };
    let tag = jwt::decode(tag)?;
    hmac::verify(key, payload.as_bytes(), &tag)
        .map_err(|_| "the requestState was changed".to_owned())?;
    let fields: Value = serde_json::from_slice(&jwt::decode(payload)?)
        .map_err(|_| "the requestState is malformed".to_owned())?;
    if fields["e"].as_u64().is_none_or(|expires| now_ms > expires) {
        return Err("the requestState has expired".to_owned());
    }
    if fields["c"] != binding.caller.as_str() {
        return Err("the requestState was handed to another caller".to_owned());
    }
    if fields["s"] != binding.server.as_str()
        || fields["m"] != binding.method.as_str()
        || fields["d"] != binding.digest.as_str()
    {
        return Err("the requestState belongs to another request".to_owned());
    }
    fields["r"]
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| "the requestState is malformed".to_owned())
}

/// What a result asks of the gateway on its way back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Shape {
    /// A complete result.
    Complete,
    /// The server needs input first (MRTR), of these kinds.
    InputRequired(Vec<&'static str>),
    /// The server made a task of the request.
    Task(String),
}

/// The shape of a result.
#[must_use]
pub fn shape(result: &Value) -> Shape {
    match result["resultType"].as_str() {
        Some("input_required") => Shape::InputRequired(
            result["inputRequests"]
                .as_object()
                .map(input_kinds)
                .unwrap_or_default(),
        ),
        Some("task") => match result["taskId"].as_str() {
            Some(task) => Shape::Task(task.to_owned()),
            None => Shape::Complete,
        },
        _ => Shape::Complete,
    }
}

/// The client headers relayed to a server. Everything else is dropped: credentials (a server must
/// not accept tokens not issued for it, and the gateway presents its own), state the gateway does
/// not relay, and hop headers. The gateway sets `Content-Type` itself, for the body it sends.
pub const FORWARDED: &[&str] = &[
    "accept",
    "mcp-protocol-version",
    "mcp-method",
    "mcp-name",
    "traceparent",
    "tracestate",
    "baggage",
];

/// Whether a client header is relayed to the server.
#[must_use]
pub fn forwarded(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    FORWARDED.contains(&name.as_str()) || name.starts_with("mcp-param-")
}

/// Response headers relayed to the client.
#[must_use]
pub fn relayed(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "content-type" | "mcp-session-id" | "mcp-protocol-version" | "cache-control"
    )
}

/// Bindings kept in memory and bounded: the oldest is forgotten first.
#[derive(Debug)]
pub struct Bounded<V> {
    entries: BTreeMap<String, (u64, V)>,
    order: BTreeMap<u64, String>,
    next: u64,
    capacity: usize,
}

impl<V> Bounded<V> {
    /// An empty map that holds at most `capacity` entries.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            entries: BTreeMap::new(),
            order: BTreeMap::new(),
            next: 0,
            capacity,
        }
    }

    /// Inserts or replaces an entry.
    pub fn insert(&mut self, key: String, value: V) {
        self.remove(&key);
        if self.entries.len() >= self.capacity
            && let Some((_, oldest)) = self.order.pop_first()
        {
            self.entries.remove(&oldest);
        }
        self.order.insert(self.next, key.clone());
        self.entries.insert(key, (self.next, value));
        self.next += 1;
    }

    /// An entry.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&V> {
        self.entries.get(key).map(|(_, value)| value)
    }

    /// Removes an entry.
    pub fn remove(&mut self, key: &str) -> Option<V> {
        let (seq, value) = self.entries.remove(key)?;
        self.order.remove(&seq);
        Some(value)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn params(value: Value) -> Map<String, Value> {
        value.as_object().unwrap().clone()
    }

    #[test]
    fn messages_parse_and_batches_do_not() {
        let (message, _) = Message::parse(
            br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x"}}"#,
        )
        .unwrap();
        assert!(matches!(message, Message::Request { ref method, .. } if method == "tools/call"));
        let (message, _) =
            Message::parse(br#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#).unwrap();
        assert!(matches!(message, Message::Notification { .. }));
        let (message, _) = Message::parse(br#"{"jsonrpc":"2.0","id":"s1","result":{}}"#).unwrap();
        assert!(matches!(message, Message::Response { .. }));
        for bad in [
            &br#"[{"jsonrpc":"2.0","id":1,"method":"ping"}]"#[..],
            br#"{"id":1,"method":"ping"}"#,
            br#"{"jsonrpc":"2.0","id":1.5,"method":"ping"}"#,
            br#"{"jsonrpc":"2.0","id":1,"method":"ping","params":[1]}"#,
            br#"{"jsonrpc":"2.0","id":1}"#,
            b"not json",
        ] {
            assert!(
                Message::parse(bad).is_err(),
                "{}",
                String::from_utf8_lossy(bad)
            );
        }
    }

    #[test]
    fn modern_routing_headers_must_match_the_body() {
        let body = params(json!({
            "name": "send_email",
            "_meta": { META_VERSION: MODERN_VERSION },
        }));
        let good = Routing {
            version: Some(MODERN_VERSION.to_owned()),
            method: Some("tools/call".to_owned()),
            name: Some("send_email".to_owned()),
        };
        check_routing("tools/call", &body, &good).unwrap();
        let encoded = Routing {
            name: Some("=?base64?c2VuZF9lbWFpbA==?=".to_owned()),
            ..good.clone()
        };
        check_routing("tools/call", &body, &encoded).unwrap();
        for (routing, expected) in [
            (
                Routing {
                    name: Some("read_note".to_owned()),
                    ..good.clone()
                },
                "does not match",
            ),
            (
                Routing {
                    name: None,
                    ..good.clone()
                },
                "Mcp-Name is missing",
            ),
            (
                Routing {
                    method: Some("tools/list".to_owned()),
                    ..good.clone()
                },
                "Mcp-Method",
            ),
            (
                Routing {
                    version: Some("2025-11-25".to_owned()),
                    ..good.clone()
                },
                "MCP-Protocol-Version",
            ),
            (
                Routing {
                    name: Some("send\u{7f}".to_owned()),
                    ..good.clone()
                },
                "invalid characters",
            ),
        ] {
            let error = check_routing("tools/call", &body, &routing).unwrap_err();
            assert!(error.contains(expected), "{expected}: {error}");
        }
        // Methods without a name need no Mcp-Name.
        check_routing(
            "tools/list",
            &params(json!({ "_meta": { META_VERSION: MODERN_VERSION } })),
            &Routing {
                name: None,
                method: Some("tools/list".to_owned()),
                ..good
            },
        )
        .unwrap();
    }

    #[test]
    fn request_state_comes_back_only_from_its_caller_for_its_request() {
        let key = hmac::Key::new(hmac::HMAC_SHA256, b"test key");
        let request = params(json!({ "name": "deploy", "arguments": { "target": "prod" } }));
        let binding = StateBinding::of("spiffe://e.org/a", "ops", "tools/call", &request).unwrap();
        let wrapped = wrap_state(&key, &binding, "server-state-1", 1_000).unwrap();
        // A retry adds inputResponses and the state, and keeps the binding.
        let mut retry = request.clone();
        retry.insert("inputResponses".to_owned(), json!({ "k": {} }));
        retry.insert("requestState".to_owned(), json!(wrapped));
        let retry_binding =
            StateBinding::of("spiffe://e.org/a", "ops", "tools/call", &retry).unwrap();
        assert_eq!(
            unwrap_state(&key, &retry_binding, &wrapped, 2_000).unwrap(),
            "server-state-1"
        );

        let other_caller =
            StateBinding::of("spiffe://e.org/b", "ops", "tools/call", &retry).unwrap();
        assert!(
            unwrap_state(&key, &other_caller, &wrapped, 2_000)
                .unwrap_err()
                .contains("another caller")
        );
        let mut changed = request.clone();
        changed["arguments"] = json!({ "target": "staging" });
        let other_request =
            StateBinding::of("spiffe://e.org/a", "ops", "tools/call", &changed).unwrap();
        assert!(
            unwrap_state(&key, &other_request, &wrapped, 2_000)
                .unwrap_err()
                .contains("another request")
        );
        assert!(
            unwrap_state(&key, &binding, &wrapped, 1_000 + STATE_TTL_MS + 1)
                .unwrap_err()
                .contains("expired")
        );
        let tampered = format!("{}x", &wrapped[..wrapped.len() - 1]);
        assert!(unwrap_state(&key, &binding, &tampered, 2_000).is_err());
        assert!(
            unwrap_state(&key, &binding, "raw-server-state", 2_000)
                .unwrap_err()
                .contains("not issued")
        );
        let other_key = hmac::Key::new(hmac::HMAC_SHA256, b"another gateway");
        assert!(
            unwrap_state(&other_key, &binding, &wrapped, 2_000)
                .unwrap_err()
                .contains("changed")
        );
    }

    #[test]
    fn results_are_shaped_filtered_and_relabelled() {
        assert_eq!(shape(&json!({ "content": [] })), Shape::Complete);
        assert_eq!(
            shape(&json!({ "resultType": "input_required", "inputRequests": {
                "a": { "method": "elicitation/create", "params": {} },
                "b": { "method": "sampling/createMessage", "params": {} },
                "c": { "method": "sampling/createMessage", "params": {} },
            }})),
            Shape::InputRequired(vec!["elicitation", "sampling"])
        );
        assert_eq!(
            shape(&json!({ "resultType": "task", "taskId": "t-1", "status": "working" })),
            Shape::Task("t-1".to_owned())
        );
        let mut list = json!({ "tools": [{ "name": "read" }, { "name": "send" }], "ttlMs": 60000, "cacheScope": "public" });
        filter_tools(&mut list, &|name| name == "read", Era::Modern);
        assert_eq!(list["tools"], json!([{ "name": "read" }]));
        assert_eq!(list["cacheScope"], "private");
        let mut forged = json!({ "content": [], "_meta": { "sanitaire/label": { "integrity": "trusted" }, "other/key": 1 } });
        assert!(strip_own_meta(&mut forged));
        assert_eq!(forged["_meta"], json!({ "other/key": 1 }));
        attach_label(&mut forged, json!({ "integrity": "untrusted" }));
        assert_eq!(forged["_meta"]["sanitaire/label"]["integrity"], "untrusted");
    }

    #[test]
    fn credentials_and_session_state_never_reach_a_server() {
        for header in [
            "Authorization",
            "Cookie",
            "Proxy-Authorization",
            "Mcp-Session-Id",
            "Last-Event-ID",
            "Host",
            "Sanitaire-Delegation",
            "X-Forwarded-For",
        ] {
            assert!(!forwarded(header), "{header}");
        }
        for header in [
            "Accept",
            "MCP-Protocol-Version",
            "Mcp-Method",
            "Mcp-Name",
            "Mcp-Param-Region",
            "traceparent",
        ] {
            assert!(forwarded(header), "{header}");
        }
    }

    #[test]
    fn bounded_maps_forget_the_oldest() {
        let mut map = Bounded::new(2);
        map.insert("a".to_owned(), 1);
        map.insert("b".to_owned(), 2);
        map.insert("a".to_owned(), 3);
        map.insert("c".to_owned(), 4);
        assert_eq!(map.get("b"), None);
        assert_eq!(map.get("a"), Some(&3));
        assert_eq!(map.get("c"), Some(&4));
    }
}
