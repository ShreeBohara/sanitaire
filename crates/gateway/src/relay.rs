//! The MCP relay: `/mcp/<server>`.
//!
//! For each request a caller sends:
//! - **tools/call** is a gate decision on the tool, with the caller's arguments labelled by its
//!   state; a refusal comes back as a tool error (`isError`). A call to a stateful server's tool
//!   that writes first records what the caller wrote into the server's state.
//! - **resources/read**, **prompts/get**, **completion/complete** and unknown methods are gate
//!   decisions on the server; refusals are JSON-RPC errors.
//! - **tools/list** comes back with only the tools the caller could be allowed to call (§6.3).
//! - **tasks/**\* reach a task only for the caller whose call created it.
//! - Everything a server returns on a call (results, errors, input requests, task results)
//!   reaches the caller as a flow labelled by the server's configuration, recorded before it is
//!   relayed: an untrusted server's answer exposes the caller that reads it (T1).
//! - A `requestState` (MRTR) is wrapped so that it comes back only from its caller, for the same
//!   request; input of a kind the server may not ask for (`input` in its configuration) is never
//!   relayed.
//! - Legacy sessions are bound to the caller that opened them, and the server's own requests on
//!   their streams are relayed or refused on the client's behalf.
//!
//! The client's credentials never reach the server: the gateway presents its own.

use std::{collections::BTreeSet, sync::Arc};

use axum::{
    Extension,
    body::{Body, Bytes},
    extract::{Path, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::Response,
};
use futures_util::StreamExt as _;
use sanitaire_schema::{
    Confidentiality, EdgeKind, GateAction, GateRequest, Integrity, Label, NodeId, NodeKind,
};
use serde_json::{Map, Value, json};

use crate::{
    config::{Effect, check_tool_name},
    gate::{Catalog, Source, memory_node, server_node, tool_node},
    mcp::{self, Era, Kind, Message, Routing, Shape, StateBinding},
    server::{App, Peer, SessionBinding, TaskBinding, Upstream, json_response, text},
    sse,
};

/// The largest answer the gateway reads from a server, in bytes.
pub const MAX_RESPONSE: usize = 16 * 1024 * 1024;

/// Headers the gateway checks against the body: each is relayed with exactly the value checked.
const ROUTING_HEADERS: &[&str] = &["mcp-protocol-version", "mcp-method", "mcp-name"];

/// What the relay knows about the request a server is answering.
#[derive(Debug, Clone)]
struct Context {
    caller: String,
    server: String,
    method: String,
    kind: Kind,
    id: Value,
    era: Era,
    params: Map<String, Value>,
    /// The tool a call or task runs.
    tool: Option<String>,
    /// The legacy session, if any.
    session: Option<String>,
    /// The client's `MCP-Protocol-Version`, for requests the gateway sends on its behalf.
    version: Option<String>,
}

/// Whether a message from the server goes on to the client.
enum Disposition {
    Relay,
    Drop,
}

/// `POST /mcp/<server>`.
pub async fn post(
    State(app): State<Arc<App>>,
    Path(server): Path<String>,
    Extension(peer): Extension<Peer>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some(upstream) = app.upstreams.get(&server).cloned() else {
        return text(StatusCode::NOT_FOUND, "no such server");
    };
    if let Err(response) = app.check_origin(&headers) {
        return response;
    }
    let caller = match app.authenticate(&peer, &headers) {
        Ok(caller) => caller.id,
        Err(why) => return app.unauthorized(&server, &why),
    };
    if let Some(token) = header_str(&headers, "sanitaire-delegation")
        && let Err(why) = app.gate.delegation(&NodeId(caller.clone()), token)
    {
        return rpc_error(StatusCode::FORBIDDEN, &Value::Null, mcp::REFUSED, &why);
    }
    let (message, raw) = match Message::parse(&body) {
        Ok(parsed) => parsed,
        Err(why) => return rpc_error(StatusCode::BAD_REQUEST, &Value::Null, -32600, &why),
    };
    match message {
        Message::Request { id, method, params } => {
            request(app, upstream, caller, id, method, params, raw, &headers).await
        }
        Message::Notification { .. } => {
            notification(&app, &upstream, &caller, &raw, &headers).await
        }
        Message::Response { id } => {
            client_response(&app, &upstream, &caller, &id, &raw, &headers).await
        }
    }
}

/// `GET /mcp/<server>`: a legacy session's stream of the server's own messages.
pub async fn get(
    State(app): State<Arc<App>>,
    Path(server): Path<String>,
    Extension(peer): Extension<Peer>,
    headers: HeaderMap,
) -> Response {
    let Some(upstream) = app.upstreams.get(&server).cloned() else {
        return text(StatusCode::NOT_FOUND, "no such server");
    };
    if let Err(response) = app.check_origin(&headers) {
        return response;
    }
    let caller = match app.authenticate(&peer, &headers) {
        Ok(caller) => caller.id,
        Err(why) => return app.unauthorized(&server, &why),
    };
    let session = match bound_session(&app, &headers, &caller, &server) {
        Ok(Some(session)) => session,
        Ok(None) => {
            return text(
                StatusCode::METHOD_NOT_ALLOWED,
                "GET is only for a legacy session's stream",
            );
        }
        Err(()) => return text(StatusCode::NOT_FOUND, "session not found"),
    };
    let context = Context {
        caller,
        server,
        method: "GET".to_owned(),
        kind: Kind::Plumbing,
        id: Value::Null,
        era: Era::Legacy,
        params: Map::new(),
        tool: None,
        session: Some(session.clone()),
        version: header_str(&headers, "mcp-protocol-version").map(str::to_owned),
    };
    match send(
        &upstream,
        reqwest::Method::GET,
        &headers,
        Some(&session),
        None,
    )
    .await
    {
        Ok(response) => respond(app, upstream, context, response).await,
        Err(why) => text(StatusCode::BAD_GATEWAY, &why),
    }
}

/// `DELETE /mcp/<server>`: ends a legacy session.
pub async fn delete(
    State(app): State<Arc<App>>,
    Path(server): Path<String>,
    Extension(peer): Extension<Peer>,
    headers: HeaderMap,
) -> Response {
    let Some(upstream) = app.upstreams.get(&server).cloned() else {
        return text(StatusCode::NOT_FOUND, "no such server");
    };
    let caller = match app.authenticate(&peer, &headers) {
        Ok(caller) => caller.id,
        Err(why) => return app.unauthorized(&server, &why),
    };
    let session = match bound_session(&app, &headers, &caller, &server) {
        Ok(Some(session)) => session,
        Ok(None) => return text(StatusCode::METHOD_NOT_ALLOWED, "no session to end"),
        Err(()) => return text(StatusCode::NOT_FOUND, "session not found"),
    };
    let result = send(
        &upstream,
        reqwest::Method::DELETE,
        &headers,
        Some(&session),
        None,
    )
    .await;
    lock(&app.sessions).remove(&session_key(&server, &session));
    match result {
        Ok(response) => Response::builder()
            .status(status_of(&response))
            .body(Body::empty())
            .unwrap_or_default(),
        Err(why) => text(StatusCode::BAD_GATEWAY, &why),
    }
}

#[allow(clippy::too_many_arguments)]
async fn request(
    app: Arc<App>,
    upstream: Arc<Upstream>,
    caller: String,
    id: Value,
    method: String,
    params: Map<String, Value>,
    raw: Value,
    headers: &HeaderMap,
) -> Response {
    let era = mcp::era(&params);
    let kind = mcp::kind(&method);
    let session = if era == Era::Legacy && method != "initialize" {
        match bound_session(&app, headers, &caller, &upstream.name) {
            Ok(session) => session,
            Err(()) => return session_not_found(&id),
        }
    } else {
        None
    };
    // A header the gateway checks must have one value, or a server could act on another.
    for name in ROUTING_HEADERS {
        if headers.get_all(*name).iter().count() > 1 {
            return rpc_error(
                StatusCode::BAD_REQUEST,
                &id,
                mcp::HEADER_MISMATCH,
                &format!("Header mismatch: {name} appears more than once"),
            );
        }
    }
    if era == Era::Modern {
        let routing = Routing {
            version: header_str(headers, "mcp-protocol-version").map(str::to_owned),
            method: header_str(headers, "mcp-method").map(str::to_owned),
            name: header_str(headers, "mcp-name").map(str::to_owned),
        };
        if let Err(why) = mcp::check_routing(&method, &params, &routing) {
            return rpc_error(StatusCode::BAD_REQUEST, &id, mcp::HEADER_MISMATCH, &why);
        }
    }
    let mut context = Context {
        caller: caller.clone(),
        server: upstream.name.clone(),
        method: method.clone(),
        kind,
        id: id.clone(),
        era,
        params: params.clone(),
        tool: None,
        session: session.clone(),
        version: header_str(headers, "mcp-protocol-version").map(str::to_owned),
    };
    let caller_node = NodeId(caller);
    let mut forward = params.clone();
    match kind {
        Kind::Plumbing => {}
        Kind::Tool => {
            let Some(tool) = params
                .get("name")
                .and_then(Value::as_str)
                .map(str::to_owned)
            else {
                return rpc_error(
                    StatusCode::OK,
                    &id,
                    mcp::INVALID_PARAMS,
                    "tools/call names a tool",
                );
            };
            if check_tool_name(&tool).is_err() {
                return refuse(&context, &format!("{tool:?} is not a valid MCP tool name"));
            }
            if let Err(why) = unwrap_state(&app, &context, &mut forward) {
                return refuse(&context, &why);
            }
            let arguments = params
                .get("arguments")
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default();
            if let Err(why) = decide(
                &app,
                &caller_node,
                tool_node(&upstream.name, &tool),
                &arguments,
            ) {
                return refuse(&context, &why);
            }
            if matches!(
                app.gate.catalog().effect(&upstream.name, &tool),
                Some(Effect::Write | Effect::ReadWrite)
            ) && let Err(why) = write_state(&app, &caller_node, &upstream.name)
            {
                return refuse(&context, &why);
            }
            context.tool = Some(tool);
        }
        Kind::Read | Kind::Other => {
            if let Err(why) = unwrap_state(&app, &context, &mut forward) {
                return refuse(&context, &why);
            }
            let mut arguments = params.clone();
            for field in ["_meta", "inputResponses", "requestState"] {
                arguments.remove(field);
            }
            arguments.insert("method".to_owned(), json!(method));
            if let Err(why) = decide(&app, &caller_node, server_node(&upstream.name), &arguments) {
                return refuse(&context, &why);
            }
            if kind == Kind::Other
                && upstream.config.stateful
                && let Err(why) = write_state(&app, &caller_node, &upstream.name)
            {
                return refuse(&context, &why);
            }
        }
        Kind::Task => {
            if !matches!(
                method.as_str(),
                "tasks/get" | "tasks/update" | "tasks/cancel" | "tasks/result"
            ) {
                return rpc_error(
                    StatusCode::OK,
                    &id,
                    mcp::REFUSED,
                    &format!(
                        "{method} is not relayed: each task belongs to the caller whose call created it"
                    ),
                );
            }
            let Some(task) = params.get("taskId").and_then(Value::as_str) else {
                return rpc_error(
                    StatusCode::OK,
                    &id,
                    mcp::INVALID_PARAMS,
                    "taskId is required",
                );
            };
            let binding = lock(&app.tasks)
                .get(&task_key(&upstream.name, task))
                .cloned();
            let Some(binding) = binding.filter(|binding| binding.caller == caller_node.0) else {
                return rpc_error(StatusCode::OK, &id, mcp::INVALID_PARAMS, "unknown task");
            };
            if method == "tasks/update" {
                let inputs = params
                    .get("inputResponses")
                    .and_then(Value::as_object)
                    .cloned()
                    .unwrap_or_default();
                if let Err(why) = decide(
                    &app,
                    &caller_node,
                    tool_node(&upstream.name, &binding.tool),
                    &inputs,
                ) {
                    return rpc_error(StatusCode::OK, &id, mcp::REFUSED, &why);
                }
                if matches!(
                    app.gate.catalog().effect(&upstream.name, &binding.tool),
                    Some(Effect::Write | Effect::ReadWrite)
                ) && let Err(why) = write_state(&app, &caller_node, &upstream.name)
                {
                    return rpc_error(StatusCode::OK, &id, mcp::REFUSED, &why);
                }
            }
            context.tool = Some(binding.tool);
        }
    }
    let body = if forward == params {
        raw
    } else {
        let mut raw = raw;
        raw["params"] = Value::Object(forward);
        raw
    };
    match send(
        &upstream,
        reqwest::Method::POST,
        headers,
        session.as_deref(),
        Some(body.to_string()),
    )
    .await
    {
        Ok(response) => respond(app, upstream, context, response).await,
        Err(why) => rpc_error(StatusCode::BAD_GATEWAY, &id, -32603, &why),
    }
}

async fn notification(
    app: &App,
    upstream: &Upstream,
    caller: &str,
    raw: &Value,
    headers: &HeaderMap,
) -> Response {
    let session = match bound_session(app, headers, caller, &upstream.name) {
        Ok(session) => session,
        Err(()) => return session_not_found(&Value::Null),
    };
    match send(
        upstream,
        reqwest::Method::POST,
        headers,
        session.as_deref(),
        Some(raw.to_string()),
    )
    .await
    {
        Ok(response) => Response::builder()
            .status(status_of(&response))
            .body(Body::empty())
            .unwrap_or_default(),
        Err(why) => text(StatusCode::BAD_GATEWAY, &why),
    }
}

/// A legacy client's answer to a request the server sent it: relayed only if the gateway relayed
/// that request to this caller.
async fn client_response(
    app: &App,
    upstream: &Upstream,
    caller: &str,
    id: &Value,
    raw: &Value,
    headers: &HeaderMap,
) -> Response {
    let session = match bound_session(app, headers, caller, &upstream.name) {
        Ok(Some(session)) => session,
        _ => return session_not_found(&Value::Null),
    };
    let relayed = lock(&app.relayed).remove(&relay_key(&upstream.name, &session, id));
    if relayed.as_deref() != Some(caller) {
        return rpc_error(
            StatusCode::BAD_REQUEST,
            &Value::Null,
            mcp::REFUSED,
            "this answers no request the gateway relayed to you",
        );
    }
    if upstream.config.stateful
        && let Err(why) = write_state(app, &NodeId(caller.to_owned()), &upstream.name)
    {
        return rpc_error(StatusCode::OK, &Value::Null, mcp::REFUSED, &why);
    }
    match send(
        upstream,
        reqwest::Method::POST,
        headers,
        Some(&session),
        Some(raw.to_string()),
    )
    .await
    {
        Ok(response) => Response::builder()
            .status(status_of(&response))
            .body(Body::empty())
            .unwrap_or_default(),
        Err(why) => text(StatusCode::BAD_GATEWAY, &why),
    }
}

/// Asks the gate about a call; an error is a refusal.
fn decide(
    app: &App,
    caller: &NodeId,
    resource: NodeId,
    values: &Map<String, Value>,
) -> Result<(), String> {
    let undecided = |why: String| {
        format!(
            "Sanitaire could not decide on {} ({why}), so it refused it.",
            resource.0
        )
    };
    app.gate
        .ensure(caller, NodeKind::Agent)
        .map_err(&undecided)?;
    let arguments = app.gate.arguments(caller, values).map_err(&undecided)?;
    let request = GateRequest {
        subject: caller.clone(),
        action: GateAction::CallTool,
        resource: resource.clone(),
        arguments,
        recipient: None,
    };
    let outcome = app.gate.check(&request, true).map_err(&undecided)?;
    if outcome.allowed() {
        Ok(())
    } else {
        Err(outcome.explain(&caller.0, &resource.0))
    }
}

/// Records what a caller sends into a stateful server's state.
fn write_state(app: &App, caller: &NodeId, server: &str) -> Result<(), String> {
    app.gate
        .flow(
            (caller, NodeKind::Agent),
            (&memory_node(server), NodeKind::Memory),
            EdgeKind::Writes,
            Source {
                integrity: Integrity::Trusted,
                confidentiality: Confidentiality::Public,
            },
        )
        .map(|_| ())
        .map_err(|why| {
            format!("Sanitaire could not record what the call writes ({why}), so it refused it.")
        })
}

/// Restores the server's own `requestState` in a retried request, if the gateway wrapped it for
/// this caller and request.
fn unwrap_state(
    app: &App,
    context: &Context,
    forward: &mut Map<String, Value>,
) -> Result<(), String> {
    let Some(state) = context.params.get("requestState") else {
        return Ok(());
    };
    let state = state.as_str().ok_or("requestState is a string")?;
    let binding = StateBinding::of(
        &context.caller,
        &context.server,
        &context.method,
        &context.params,
    )?;
    let original = mcp::unwrap_state(&app.state_key, &binding, state, now_ms())
        .map_err(|why| format!("Sanitaire refused the retry: {why}."))?;
    forward.insert("requestState".to_owned(), json!(original));
    Ok(())
}

/// The refusal of a request: a tool error for a call, so the model can carry on with safe work,
/// and a JSON-RPC error otherwise.
fn refuse(context: &Context, why: &str) -> Response {
    json_response(StatusCode::OK, &withheld(context, why))
}

fn withheld(context: &Context, why: &str) -> Value {
    if context.kind == Kind::Tool {
        mcp::result(&context.id, mcp::tool_error(context.era, why))
    } else {
        mcp::error(&context.id, mcp::REFUSED, why)
    }
}

async fn send(
    upstream: &Upstream,
    method: reqwest::Method,
    headers: &HeaderMap,
    session: Option<&str>,
    body: Option<String>,
) -> Result<reqwest::Response, String> {
    let mut outgoing = reqwest::header::HeaderMap::new();
    for (name, value) in headers {
        if ROUTING_HEADERS.contains(&name.as_str()) {
            outgoing.insert(name.clone(), value.clone());
        } else if mcp::forwarded(name.as_str()) {
            outgoing.append(name.clone(), value.clone());
        }
    }
    if let Some(session) = session
        && let Ok(value) = HeaderValue::from_str(session)
    {
        outgoing.insert("mcp-session-id", value);
    }
    if let Some((name, value)) = &upstream.credential
        && let (Ok(name), Ok(value)) = (
            reqwest::header::HeaderName::from_bytes(name.as_bytes()),
            HeaderValue::from_str(value),
        )
    {
        let mut value = value;
        value.set_sensitive(true);
        outgoing.insert(name, value);
    }
    let mut request = upstream
        .client
        .request(method, &upstream.url)
        .headers(outgoing);
    if let Some(body) = body {
        request = request
            .header(header::CONTENT_TYPE, "application/json")
            .body(body);
    }
    request
        .send()
        .await
        .map_err(|error| format!("{} is unreachable: {error}", upstream.name))
}

async fn respond(
    app: Arc<App>,
    upstream: Arc<Upstream>,
    context: Context,
    response: reqwest::Response,
) -> Response {
    let status = status_of(&response);
    if context.method == "initialize"
        && status.is_success()
        && let Some(session) = response
            .headers()
            .get("mcp-session-id")
            .and_then(|value| value.to_str().ok())
    {
        lock(&app.sessions).insert(
            session_key(&context.server, session),
            SessionBinding {
                caller: context.caller.clone(),
                server: context.server.clone(),
            },
        );
    }
    if status == StatusCode::NOT_FOUND
        && let Some(session) = &context.session
    {
        lock(&app.sessions).remove(&session_key(&context.server, session));
    }
    let content_type = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_ascii_lowercase();
    let mut builder = Response::builder().status(status);
    for (name, value) in response.headers() {
        if mcp::relayed(name.as_str()) && name != header::CONTENT_TYPE {
            builder = builder.header(name, value);
        }
    }
    if content_type.starts_with("text/event-stream") {
        let stream = relay_stream(app, upstream, context, response);
        return builder
            .header(header::CONTENT_TYPE, "text/event-stream")
            .header(header::CACHE_CONTROL, "no-cache")
            .body(Body::from_stream(stream))
            .unwrap_or_default();
    }
    let bytes = match read_bounded(response).await {
        Ok(bytes) => bytes,
        Err(why) => return rpc_error(StatusCode::BAD_GATEWAY, &context.id, -32603, &why),
    };
    if bytes.is_empty() {
        return builder.body(Body::empty()).unwrap_or_default();
    }
    let Ok(mut message) = serde_json::from_slice::<Value>(&bytes) else {
        return rpc_error(
            StatusCode::BAD_GATEWAY,
            &context.id,
            -32603,
            &format!(
                "{} answered with something that is not JSON",
                context.server
            ),
        );
    };
    match on_message(&app, &upstream, &context, &mut message) {
        Disposition::Relay => builder
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(message.to_string()))
            .unwrap_or_default(),
        Disposition::Drop => rpc_error(
            StatusCode::BAD_GATEWAY,
            &context.id,
            -32603,
            &format!("{}'s answer was withheld", context.server),
        ),
    }
}

/// Relays a server's event stream, looking at each message on the way.
fn relay_stream(
    app: Arc<App>,
    upstream: Arc<Upstream>,
    context: Context,
    response: reqwest::Response,
) -> impl futures_util::Stream<Item = Result<Bytes, std::io::Error>> {
    let (sender, receiver) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(16);
    tokio::spawn(async move {
        let mut parser = sse::Parser::default();
        let mut chunks = response.bytes_stream();
        while let Some(Ok(chunk)) = chunks.next().await {
            let Ok(events) = parser.push(&chunk) else {
                break;
            };
            for mut event in events {
                let Ok(mut message) = serde_json::from_str::<Value>(&event.data) else {
                    continue;
                };
                if let Disposition::Relay = on_message(&app, &upstream, &context, &mut message) {
                    event.data = message.to_string();
                    if sender.send(Ok(Bytes::from(event.to_wire()))).await.is_err() {
                        return;
                    }
                }
            }
        }
    });
    futures_util::stream::unfold(receiver, |mut receiver| async move {
        receiver.recv().await.map(|item| (item, receiver))
    })
}

fn on_message(
    app: &Arc<App>,
    upstream: &Arc<Upstream>,
    context: &Context,
    message: &mut Value,
) -> Disposition {
    match message
        .get("method")
        .and_then(Value::as_str)
        .map(str::to_owned)
    {
        None => {
            let answers = message.get("id") == Some(&context.id)
                && (message.get("result").is_some() || message.get("error").is_some());
            if answers {
                on_response(app, upstream, context, message);
                Disposition::Relay
            } else {
                Disposition::Drop
            }
        }
        Some(method) if message.get("id").is_some() => {
            on_server_request(app, upstream, context, message, &method)
        }
        Some(_) => Disposition::Relay,
    }
}

fn on_response(app: &App, upstream: &Upstream, context: &Context, message: &mut Value) {
    if message.get("result").is_none() {
        // An error's message is the server's words on their way to the caller.
        if context.kind != Kind::Plumbing
            && let Err(why) = record_read(app, context)
        {
            *message = withheld(context, &why);
        }
        return;
    }
    let catalog = app.gate.catalog();
    let result = &mut message["result"];
    mcp::strip_own_meta(result);
    if context.kind == Kind::Plumbing {
        if context.method == "tools/list" {
            let caller = NodeId(context.caller.clone());
            let nodes: Vec<NodeId> = mcp::tool_names(result)
                .iter()
                .map(|name| tool_node(&context.server, name))
                .collect();
            // If the gate cannot say, the caller sees nothing.
            let visible: BTreeSet<String> = app
                .gate
                .visible(&caller, &nodes)
                .map(|visible| visible.into_iter().map(|node| node.0).collect())
                .unwrap_or_default();
            mcp::filter_tools(
                result,
                &|name| visible.contains(&tool_node(&context.server, name).0),
                context.era,
            );
        }
        return;
    }
    let shape = mcp::shape(result);
    let asked = result
        .get("inputRequests")
        .and_then(Value::as_object)
        .map(mcp::input_kinds)
        .unwrap_or_default();
    if let Some(kind) = asked
        .iter()
        .find(|kind| !upstream.config.input.iter().any(|allowed| allowed == *kind))
    {
        *message = withheld(
            context,
            &format!(
                "{} asked the caller for {kind}, which the gateway does not relay from it.",
                context.server
            ),
        );
        return;
    }
    if let (Shape::Task(task), Kind::Tool, Some(tool)) = (&shape, context.kind, &context.tool) {
        lock(&app.tasks).insert(
            task_key(&context.server, task),
            TaskBinding {
                caller: context.caller.clone(),
                tool: tool.clone(),
            },
        );
    }
    // What reaches the caller's model: a result (inline in a finished task's `tasks/get`), but not
    // an acknowledgement, and of input requests only sampling (server-chosen messages for the
    // model). An elicitation is addressed to the person, and roots carry nothing from the server.
    let waiting = matches!(shape, Shape::InputRequired(_))
        || (context.kind == Kind::Task && result["status"] == "input_required");
    let acknowledgement = context.kind == Kind::Task
        && matches!(context.method.as_str(), "tasks/update" | "tasks/cancel");
    let reaches_model = if waiting {
        asked.iter().any(|kind| mcp::reaches_model(kind))
    } else {
        !acknowledgement
    };
    if reaches_model {
        let label = match record_read(app, context) {
            Ok(label) => label,
            Err(why) => {
                *message = withheld(context, &why);
                return;
            }
        };
        let (from, _) = source_node(catalog, context);
        mcp::attach_label(
            result,
            json!({
                "integrity": label.integrity,
                "confidentiality": label.confidentiality,
                "source": from.0,
            }),
        );
    }
    if matches!(shape, Shape::InputRequired(_))
        && let Some(state) = result.get("requestState").and_then(Value::as_str)
    {
        let wrapped = StateBinding::of(
            &context.caller,
            &context.server,
            &context.method,
            &context.params,
        )
        .and_then(|binding| mcp::wrap_state(&app.state_key, &binding, state, now_ms()));
        match wrapped {
            Ok(wrapped) => result["requestState"] = json!(wrapped),
            Err(why) => *message = withheld(context, &why),
        }
    }
}

/// A request the server sends a legacy client on a stream: relayed if the server may ask for
/// that kind of input, after recording that its content reaches the caller; otherwise refused on
/// the client's behalf.
fn on_server_request(
    app: &Arc<App>,
    upstream: &Arc<Upstream>,
    context: &Context,
    message: &Value,
    method: &str,
) -> Disposition {
    if method == "ping" {
        return Disposition::Relay;
    }
    let id = message["id"].clone();
    let allowed = mcp::input_kind(method)
        .is_some_and(|kind| upstream.config.input.iter().any(|allowed| allowed == kind));
    let recorded = mcp::input_kind(method).is_none_or(|kind| !mcp::reaches_model(kind))
        || record_read(app, context).is_ok();
    match &context.session {
        Some(session) if allowed && recorded => {
            lock(&app.relayed).insert(
                relay_key(&context.server, session, &id),
                context.caller.clone(),
            );
            Disposition::Relay
        }
        _ => {
            refuse_upstream(
                upstream.clone(),
                context.clone(),
                id,
                format!(
                    "the Sanitaire gateway does not relay {method} from {}",
                    upstream.name
                ),
            );
            Disposition::Drop
        }
    }
}

/// Answers a server's request with an error, as the client would have.
fn refuse_upstream(upstream: Arc<Upstream>, context: Context, id: Value, why: String) {
    tokio::spawn(async move {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::ACCEPT,
            HeaderValue::from_static("application/json, text/event-stream"),
        );
        if let Some(version) = context
            .version
            .as_deref()
            .and_then(|v| HeaderValue::from_str(v).ok())
        {
            headers.insert("mcp-protocol-version", version);
        }
        let body = mcp::error(&id, -32601, &why).to_string();
        let _ = send(
            &upstream,
            reqwest::Method::POST,
            &headers,
            context.session.as_deref(),
            Some(body),
        )
        .await;
    });
}

/// Records that what the server returned reaches the caller, and returns its label.
fn record_read(app: &App, context: &Context) -> Result<Label, String> {
    let catalog = app.gate.catalog();
    let (from, kind) = source_node(catalog, context);
    app.gate
        .flow(
            (&from, kind),
            (&NodeId(context.caller.clone()), NodeKind::Agent),
            EdgeKind::Reads,
            catalog.source(&context.server),
        )
        .map_err(|why| {
            format!(
                "Sanitaire could not record what {} returned ({why}), so it withheld it.",
                context.server
            )
        })
}

/// Where what a server returns comes from: its stored state when the tool reads it, or the tool
/// or server itself.
fn source_node(catalog: &Catalog, context: &Context) -> (NodeId, NodeKind) {
    match &context.tool {
        Some(tool) => match catalog.effect(&context.server, tool) {
            Some(Effect::Read | Effect::ReadWrite) => {
                (memory_node(&context.server), NodeKind::Memory)
            }
            _ => (tool_node(&context.server, tool), NodeKind::Tool),
        },
        None if catalog
            .server(&context.server)
            .is_some_and(|server| server.stateful) =>
        {
            (memory_node(&context.server), NodeKind::Memory)
        }
        None => (server_node(&context.server), NodeKind::McpServer),
    }
}

async fn read_bounded(response: reqwest::Response) -> Result<Vec<u8>, String> {
    let mut body = Vec::new();
    let mut chunks = response.bytes_stream();
    while let Some(chunk) = chunks.next().await {
        let chunk = chunk.map_err(|error| error.to_string())?;
        if body.len() + chunk.len() > MAX_RESPONSE {
            return Err("the server's answer is too large".to_owned());
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// The legacy session a request names, if it is this caller's session with this server.
fn bound_session(
    app: &App,
    headers: &HeaderMap,
    caller: &str,
    server: &str,
) -> Result<Option<String>, ()> {
    let Some(session) = header_str(headers, "mcp-session-id") else {
        return Ok(None);
    };
    match lock(&app.sessions).get(&session_key(server, session)) {
        Some(binding) if binding.caller == caller && binding.server == server => {
            Ok(Some(session.to_owned()))
        }
        _ => Err(()),
    }
}

fn session_not_found(id: &Value) -> Response {
    rpc_error(StatusCode::NOT_FOUND, id, -32001, "session not found")
}

fn rpc_error(status: StatusCode, id: &Value, code: i64, message: &str) -> Response {
    json_response(status, &mcp::error(id, code, message))
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|value| value.to_str().ok())
}

fn status_of(response: &reqwest::Response) -> StatusCode {
    StatusCode::from_u16(response.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY)
}

fn task_key(server: &str, task: &str) -> String {
    format!("{server}\u{0}{task}")
}

fn relay_key(server: &str, session: &str, id: &Value) -> String {
    format!("{server}\u{0}{session}\u{0}{id}")
}

/// Session ids are the server's: two servers may issue the same one.
fn session_key(server: &str, session: &str) -> String {
    format!("{server}\u{0}{session}")
}

fn lock<T>(mutex: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| {
            u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
        })
}
