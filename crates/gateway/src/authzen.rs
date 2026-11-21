//! The OpenID AuthZEN Authorization API 1.0 over the gateway's kernel, so another gateway (a
//! policy enforcement point) can ask it the same questions its own relay asks.
//!
//! An evaluation maps onto a gate request (§6.1): the subject is the agent, the action is
//! `call_tool` (or MCP's `tools/call`), `request_credential` or `mint_credential`, and the
//! resource is the sink. An entity whose `id` is a URI names that node; otherwise it names
//! `<type>://<id>`, so `{"type": "tool", "id": "mcp/notes/read_note"}` is the gateway's node for
//! that tool. The context may carry the call's `arguments` (labelled by the subject's state, as
//! the relay labels them), a `recipient` for minting, and under `sanitaire`:
//! - `enforce: true`: the evaluation is the action itself, about to happen. The decision is then
//!   recorded, and an exposed subject denied a high-sensitivity action becomes infected (T2).
//!   Without it an evaluation records nothing, so listing what a subject could do is harmless.
//! - `delegation`: a delegation token whose current actor is the subject; from then on the
//!   subject's authority is what it carries (§5.5).
//!
//! An AuthZEN decision is a boolean. The gate's escalations need a person and come back as
//! `false`; the context says why, under `reason_admin`, `reason_user` and `sanitaire`.
//!
//! AuthZEN has no way to say that data reached a subject, so `POST /sanitaire/v1/flows` lets an
//! enforcement point report it: a tool's result reaching its caller, or a caller's arguments
//! reaching a stateful server.

// Checks that fail return the response to send, which is large; boxing it buys nothing here.
#![allow(clippy::result_large_err)]

use std::sync::Arc;

use axum::{
    Extension,
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::Response,
};
use sanitaire_schema::{
    Confidentiality, EdgeKind, GateAction, GateRequest, Integrity, NodeId, NodeKind,
};
use serde_json::{Map, Value, json};

use crate::{
    config::Effect,
    gate::{Source, memory_node, parse_tool_node},
    identity::Caller,
    server::{App, Peer, json_response, text},
};

/// The longest entity identifier accepted, in bytes.
const MAX_ID: usize = 2048;

/// The most evaluations in one request.
const MAX_EVALUATIONS: usize = 256;

/// `GET /.well-known/authzen-configuration`.
pub async fn metadata(State(app): State<Arc<App>>) -> Response {
    json_response(
        StatusCode::OK,
        &json!({
            "policy_decision_point": app.base_url,
            "access_evaluation_endpoint": format!("{}/access/v1/evaluation", app.base_url),
            "access_evaluations_endpoint": format!("{}/access/v1/evaluations", app.base_url),
        }),
    )
}

/// One evaluation, its defaults applied.
#[derive(Debug, Clone, PartialEq)]
pub struct Evaluation {
    /// The subject's node.
    pub subject: NodeId,
    /// The action's name.
    pub action: String,
    /// The resource's node.
    pub resource: NodeId,
    /// The context.
    pub context: Map<String, Value>,
}

/// The node an AuthZEN entity names.
///
/// # Errors
/// Fails, with the reason, if the entity lacks a string `type` or `id`, or names no valid node.
pub fn node_of(entity: &Value, what: &str) -> Result<NodeId, String> {
    let kind = entity["type"]
        .as_str()
        .ok_or_else(|| format!("the {what} has no type"))?;
    let id = entity["id"]
        .as_str()
        .ok_or_else(|| format!("the {what} has no id"))?;
    let node = if id.contains("://") {
        id.to_owned()
    } else {
        format!("{kind}://{id}")
    };
    if id.is_empty() || kind.is_empty() || node.len() > MAX_ID || node.chars().any(char::is_control)
    {
        return Err(format!("the {what} does not name a node"));
    }
    sanitaire_kernel::spiffe::parse(&node)?;
    Ok(NodeId(node))
}

fn parse(fields: &Map<String, Value>) -> Result<Evaluation, String> {
    let entity = |key: &str| {
        fields
            .get(key)
            .ok_or_else(|| format!("the {key} is required"))
    };
    let action = entity("action")?["name"]
        .as_str()
        .ok_or("the action has no name")?
        .to_owned();
    Ok(Evaluation {
        subject: node_of(entity("subject")?, "subject")?,
        action,
        resource: node_of(entity("resource")?, "resource")?,
        context: match fields.get("context") {
            None => Map::new(),
            Some(Value::Object(context)) => context.clone(),
            Some(_) => return Err("the context must be an object".to_owned()),
        },
    })
}

/// What one evaluation decides: an AuthZEN decision.
#[must_use]
pub fn decide(app: &App, evaluation: &Evaluation) -> Value {
    let deny = |code: &str, why: &str| {
        json!({
            "decision": false,
            "context": {
                "reason_admin": { "403": why },
                "reason_user": { "403": "Sanitaire refused this action." },
                "sanitaire": { "verdict": "deny", "reasons": [code] },
            },
        })
    };
    let action = match evaluation.action.as_str() {
        "call_tool" | "tools/call" => GateAction::CallTool,
        "request_credential" => GateAction::RequestCredential,
        "mint_credential" => GateAction::MintCredential,
        other => {
            return deny(
                "unknown-action",
                &format!("{other:?} is not an action Sanitaire decides"),
            );
        }
    };
    let options = evaluation
        .context
        .get("sanitaire")
        .and_then(Value::as_object);
    let enforce = options
        .and_then(|options| options.get("enforce"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if let Err(why) = app.gate.ensure(&evaluation.subject, NodeKind::Agent) {
        return deny("error", &why);
    }
    if let Some(token) = options
        .and_then(|options| options.get("delegation"))
        .and_then(Value::as_str)
        && let Err(why) = app.gate.delegation(&evaluation.subject, token)
    {
        return deny("delegation-refused", &why);
    }
    let values = evaluation
        .context
        .get("arguments")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let arguments = match app.gate.arguments(&evaluation.subject, &values) {
        Ok(arguments) => arguments,
        Err(why) => return deny("error", &why),
    };
    let recipient = match evaluation.context.get("recipient") {
        None => None,
        Some(entity) => match node_of(entity, "recipient") {
            Ok(node) => Some(node),
            Err(why) => return deny("error", &why),
        },
    };
    let request = GateRequest {
        subject: evaluation.subject.clone(),
        action,
        resource: evaluation.resource.clone(),
        arguments,
        recipient,
    };
    match app.gate.check(&request, enforce) {
        Ok(outcome) => {
            let sanitaire = json!({
                "verdict": outcome.verdict,
                "reasons": outcome.reasons,
                "policy": outcome.policy,
                "compartment": outcome.compartment,
            });
            if outcome.allowed() {
                json!({ "decision": true, "context": { "sanitaire": sanitaire } })
            } else {
                let why = outcome.explain(&evaluation.subject.0, &evaluation.resource.0);
                json!({
                    "decision": false,
                    "context": {
                        "reason_admin": { "403": why },
                        "reason_user": { "403": "Sanitaire refused this action." },
                        "sanitaire": sanitaire,
                    },
                })
            }
        }
        Err(why) => deny("error", &why),
    }
}

/// Authenticates an enforcement point.
fn client(app: &App, peer: &Peer, headers: &HeaderMap) -> Result<Caller, Response> {
    let caller = app
        .authenticate(peer, headers)
        .map_err(|why| text(StatusCode::UNAUTHORIZED, &why))?;
    if app.config.authzen.clients.contains(&caller.id) {
        Ok(caller)
    } else {
        Err(text(
            StatusCode::FORBIDDEN,
            &format!("{} may not use this decision point", caller.id),
        ))
    }
}

/// Echoes the request's `X-Request-ID`, as AuthZEN requires.
fn with_request_id(mut response: Response, headers: &HeaderMap) -> Response {
    if let Some(id) = headers.get("x-request-id") {
        response.headers_mut().insert("x-request-id", id.clone());
    }
    response
}

fn body_object(body: &Bytes) -> Result<Map<String, Value>, Response> {
    match serde_json::from_slice::<Value>(body) {
        Ok(Value::Object(object)) => Ok(object),
        _ => Err(text(
            StatusCode::BAD_REQUEST,
            "the body must be a JSON object",
        )),
    }
}

/// `POST /access/v1/evaluation`.
pub async fn evaluation(
    State(app): State<Arc<App>>,
    Extension(peer): Extension<Peer>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let response = (|| {
        client(&app, &peer, &headers)?;
        let fields = body_object(&body)?;
        let evaluation = parse(&fields).map_err(|why| text(StatusCode::BAD_REQUEST, &why))?;
        Ok::<_, Response>(json_response(StatusCode::OK, &decide(&app, &evaluation)))
    })()
    .unwrap_or_else(|response| response);
    with_request_id(response, &headers)
}

/// `POST /access/v1/evaluations`: several evaluations, with defaults, in order, short-circuited as
/// `options.evaluations_semantic` asks.
pub async fn evaluations(
    State(app): State<Arc<App>>,
    Extension(peer): Extension<Peer>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let response = (|| {
        client(&app, &peer, &headers)?;
        let fields = body_object(&body)?;
        let bad = |why: String| text(StatusCode::BAD_REQUEST, &why);
        let items = match fields.get("evaluations") {
            None => Vec::new(),
            Some(Value::Array(items)) => items.clone(),
            Some(_) => return Err(bad("evaluations must be an array".to_owned())),
        };
        if items.is_empty() {
            let evaluation = parse(&fields).map_err(bad)?;
            return Ok(json_response(StatusCode::OK, &decide(&app, &evaluation)));
        }
        if items.len() > MAX_EVALUATIONS {
            return Err(bad(format!(
                "at most {MAX_EVALUATIONS} evaluations at once"
            )));
        }
        let semantic = fields
            .get("options")
            .and_then(|options| options.get("evaluations_semantic"))
            .map_or(Some("execute_all"), Value::as_str);
        let stop_on = match semantic {
            Some("execute_all") => None,
            Some("deny_on_first_deny") => Some(false),
            Some("permit_on_first_permit") => Some(true),
            _ => return Err(bad("unknown evaluations_semantic".to_owned())),
        };
        let mut parsed = Vec::with_capacity(items.len());
        for (index, item) in items.iter().enumerate() {
            let Value::Object(item) = item else {
                return Err(bad(format!("evaluation {index} is not an object")));
            };
            let mut merged = Map::new();
            for key in ["subject", "action", "resource", "context"] {
                if let Some(value) = item.get(key).or_else(|| fields.get(key)) {
                    merged.insert(key.to_owned(), value.clone());
                }
            }
            parsed.push(parse(&merged).map_err(|why| bad(format!("evaluation {index}: {why}")))?);
        }
        let mut decisions = Vec::new();
        for evaluation in &parsed {
            let decision = decide(&app, evaluation);
            let allowed = decision["decision"] == true;
            decisions.push(decision);
            if stop_on == Some(allowed) {
                break;
            }
        }
        Ok(json_response(
            StatusCode::OK,
            &json!({ "evaluations": decisions }),
        ))
    })()
    .unwrap_or_else(|response| response);
    with_request_id(response, &headers)
}

/// `POST /sanitaire/v1/flows`: an enforcement point reports that a tool's `result` reached its
/// subject, or that the subject's `arguments` reached the tool. Labels come from this gateway's
/// configuration of the tool's server; an unknown server's results are untrusted.
pub async fn flows(
    State(app): State<Arc<App>>,
    Extension(peer): Extension<Peer>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let response = (|| {
        client(&app, &peer, &headers)?;
        let fields = body_object(&body)?;
        let bad = |why: String| text(StatusCode::BAD_REQUEST, &why);
        let subject =
            node_of(fields.get("subject").unwrap_or(&Value::Null), "subject").map_err(bad)?;
        let resource =
            node_of(fields.get("resource").unwrap_or(&Value::Null), "resource").map_err(bad)?;
        let catalog = app.gate.catalog();
        let (server, tool) = parse_tool_node(&resource.0)
            .map_or((None, None), |(server, tool)| (Some(server), Some(tool)));
        let effect = server
            .zip(tool)
            .and_then(|(server, tool)| catalog.effect(server, tool));
        let fail = |why: String| text(StatusCode::INTERNAL_SERVER_ERROR, &why);
        let recorded = match fields.get("direction").and_then(Value::as_str) {
            Some("result") => {
                let source = server.map_or(
                    Source {
                        integrity: Integrity::Untrusted,
                        confidentiality: Confidentiality::Internal,
                    },
                    |server| catalog.source(server),
                );
                let from = match (effect, server) {
                    (Some(Effect::Read | Effect::ReadWrite), Some(server)) => {
                        (memory_node(server), NodeKind::Memory)
                    }
                    _ => (resource.clone(), NodeKind::Tool),
                };
                app.gate
                    .flow(
                        (&from.0, from.1),
                        (&subject, NodeKind::Agent),
                        EdgeKind::Reads,
                        source,
                    )
                    .map_err(fail)?;
                true
            }
            Some("arguments") => match (effect, server) {
                (Some(Effect::Write | Effect::ReadWrite), Some(server)) => {
                    app.gate
                        .flow(
                            (&subject, NodeKind::Agent),
                            (&memory_node(server), NodeKind::Memory),
                            EdgeKind::Writes,
                            Source {
                                integrity: Integrity::Trusted,
                                confidentiality: Confidentiality::Public,
                            },
                        )
                        .map_err(fail)?;
                    true
                }
                _ => false,
            },
            _ => return Err(bad("direction is \"result\" or \"arguments\"".to_owned())),
        };
        let compartment = app.gate.compartment(&subject).map_err(fail)?;
        Ok(json_response(
            StatusCode::OK,
            &json!({ "recorded": recorded, "compartment": compartment }),
        ))
    })()
    .unwrap_or_else(|response| response);
    with_request_id(response, &headers)
}
