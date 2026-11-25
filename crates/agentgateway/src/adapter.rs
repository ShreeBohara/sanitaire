//! ExtMcp's two checks, answered by asking a Sanitaire gateway.
//!
//! - **CheckRequest** is the decision. A `tools/call` is a decision on the tool, with its
//!   arguments. `resources/read`, `prompts/get`, `completion/complete` and methods the protocol
//!   does not define are decisions on the server, as Sanitaire's own relay makes them. Each is
//!   enforced (it is the action itself, so Sanitaire records it), and records what the call will
//!   return as reaching the caller, because agentgateway passes JSON-RPC errors and notifications
//!   around the response check.
//! - **CheckResponse** reports the result before agentgateway returns it, so a read of a stateful
//!   server's data is recorded after any write that came before it.
//!
//! The protocol's plumbing (listings, `initialize`, subscriptions) passes. Every failure refuses:
//! a call Sanitaire was not asked about does not happen, and a result it did not record is
//! withheld.

use prost_types::{Struct, value::Kind as ValueKind};
use serde_json::{Map, Value, json};

use crate::{
    config::{Config, is_server_name},
    ext_mcp::{
        AuthorizationError, Code, McpRequest, McpRequestResult, McpResponse, McpResponseResult,
        Outcome, Pass,
    },
    pdp::{Decision, Sanitaire, entity},
};

/// The `metadata` entry naming the caller.
pub const CALLER: &str = "caller";

/// The `metadata` entry naming the tool, read in the response phase when present.
pub const TOOL: &str = "tool";

/// What the gate does with a method; the same split as Sanitaire's relay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Discovery, listings, subscriptions, liveness: passed.
    Plumbing,
    /// A tool call: a decision on the tool.
    Tool,
    /// A read of the server's data: a decision on the server.
    Read,
    /// A request about a task: passed, and its answer is a flow from the server.
    Task,
    /// Anything else, decided like a read.
    Other,
}

/// The kind of a method, as Sanitaire's relay sorts them.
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
        method if method.starts_with("notifications/") => Kind::Plumbing,
        _ => Kind::Other,
    }
}

/// A refusal, as agentgateway shows it: a tool error's text for `tools/call` in the request
/// phase, a JSON-RPC error otherwise.
fn refusal(reason: impl Into<String>, data: Option<&Value>) -> Outcome {
    Outcome::Error(AuthorizationError {
        code: Code::PermissionDenied as i32,
        reason: reason.into(),
        mcp_error: data.map(|data| data.to_string().into_bytes()),
    })
}

fn metadata_string<'a>(metadata: Option<&'a Struct>, key: &str) -> Option<&'a str> {
    match metadata?.fields.get(key)?.kind.as_ref()? {
        ValueKind::StringValue(value) if !value.is_empty() => Some(value),
        _ => None,
    }
}

/// What a request phase check asks of the gate.
#[derive(Debug, Clone, PartialEq)]
pub enum Plan {
    /// Plumbing: pass without asking.
    Pass,
    /// An enforced decision, which also records what the call returns.
    Decide {
        /// The caller's node.
        subject: String,
        /// The AuthZEN action.
        action: String,
        /// The AuthZEN resource: the tool, or the server.
        resource: Value,
        /// Everything the call sends that the gate labels.
        arguments: Value,
    },
}

/// The caller's node and the Sanitaire server a check concerns.
fn caller_and_server<'a>(
    config: &'a Config,
    service_names: &'a [String],
    metadata: Option<&Struct>,
) -> Result<(String, &'a str), String> {
    let id = metadata_string(metadata, CALLER).ok_or(
        "agentgateway did not say who is calling: its processor needs `metadata: { caller: ... }`, such as jwt.sub",
    )?;
    if id.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("the caller's identity has spaces or control characters".to_owned());
    }
    let [target] = service_names else {
        return Err("agentgateway did not name one server for the call".to_owned());
    };
    let server = config.server(target);
    if !is_server_name(server) {
        return Err(format!(
            "{server:?} is not a Sanitaire server name: map it under [servers]"
        ));
    }
    Ok((config.callers.subject.replace("{id}", id), server))
}

/// What the gate is asked about a request, if anything.
///
/// # Errors
/// Fails, saying why, if the request does not say who calls, which one server it goes to, or
/// what it calls.
pub fn plan(config: &Config, request: &McpRequest) -> Result<Plan, String> {
    let kind = kind(&request.method);
    if matches!(kind, Kind::Plumbing | Kind::Task) {
        return Ok(Plan::Pass);
    }
    let (subject, server) = caller_and_server(
        config,
        &request.service_names,
        request.metadata_context.as_ref(),
    )?;
    let params = match request.mcp_request.as_deref() {
        None => Map::new(),
        Some(raw) => match serde_json::from_slice(raw) {
            Ok(Value::Object(params)) => params,
            _ => return Err("the call's params are not a JSON object".to_owned()),
        },
    };
    let (action, resource, arguments) = match kind {
        Kind::Tool => {
            let tool = params
                .get("name")
                .and_then(Value::as_str)
                .filter(|tool| !tool.is_empty())
                .ok_or("the call names no tool")?;
            let arguments = match params.get("arguments") {
                None | Some(Value::Null) => json!({}),
                Some(Value::Object(arguments)) => Value::Object(arguments.clone()),
                Some(_) => return Err("the tool's arguments are not an object".to_owned()),
            };
            (
                "tools/call",
                entity("tool", &format!("mcp/{server}/{tool}")),
                arguments,
            )
        }
        // As the relay labels them: everything the request sends, apart from its metadata.
        _ => {
            let mut arguments = Value::Object(without_meta(&params));
            arguments["#method"] = json!(request.method);
            let action = if kind == Kind::Read {
                request.method.as_str()
            } else {
                "call_tool"
            };
            (action, entity("mcp", server), arguments)
        }
    };
    Ok(Plan::Decide {
        subject,
        action: action.to_owned(),
        resource,
        arguments,
    })
}

/// Who a response reaches and what it comes from, if it is reported at all.
///
/// # Errors
/// Fails, saying why, if the response does not say who called or which one server answered.
pub fn report_target(
    config: &Config,
    response: &McpResponse,
) -> Result<Option<(String, Value)>, String> {
    let kind = kind(&response.method);
    if kind == Kind::Plumbing {
        return Ok(None);
    }
    let metadata = response.metadata_context.as_ref();
    let (subject, server) = caller_and_server(config, &response.service_names, metadata)?;
    // A tool's result comes from the tool, or from its server's state when it reads it; the
    // gateway can tell which only if agentgateway says which tool answered. Otherwise the server's
    // node stands for it, which for a stateful server is its state: never less tainted than the
    // truth.
    let resource = match (kind, metadata_string(metadata, TOOL)) {
        (Kind::Tool, Some(tool)) => entity("tool", &format!("mcp/{server}/{tool}")),
        _ => entity("mcp", server),
    };
    Ok(Some((subject, resource)))
}

/// Answers agentgateway's checks for one Sanitaire gateway.
#[derive(Debug)]
pub struct Adapter {
    config: Config,
    sanitaire: Sanitaire,
}

impl Adapter {
    /// An adapter for `config`.
    ///
    /// # Errors
    /// Fails if the Sanitaire client cannot be built.
    pub fn new(config: Config) -> Result<Self, String> {
        let sanitaire = Sanitaire::new(&config.sanitaire)?;
        Ok(Self { config, sanitaire })
    }

    /// The request phase: Sanitaire's decision.
    pub async fn check_request(&self, request: &McpRequest) -> McpRequestResult {
        let outcome = match self.decide(request).await {
            Ok(outcome) => outcome,
            Err(why) => refusal(
                format!("Sanitaire could not decide, so it refused: {why}"),
                None,
            ),
        };
        McpRequestResult {
            result: Some(outcome),
            header_mutation: None,
            metadata: None,
        }
    }

    async fn decide(&self, request: &McpRequest) -> Result<Outcome, String> {
        let Plan::Decide {
            subject,
            action,
            resource,
            arguments,
        } = plan(&self.config, request)?
        else {
            return Ok(Outcome::Pass(Pass {}));
        };
        let decision: Decision = self
            .sanitaire
            .evaluate(&subject, &action, resource, arguments, true)
            .await?;
        Ok(if decision.allowed {
            Outcome::Pass(Pass {})
        } else {
            let reason = if decision.detail.is_empty() {
                "Sanitaire refused this action.".to_owned()
            } else {
                decision.detail
            };
            refusal(reason, Some(&json!({ "sanitaire": decision.sanitaire })))
        })
    }

    /// The response phase: the result is reported before agentgateway returns it.
    pub async fn check_response(&self, response: &McpResponse) -> McpResponseResult {
        let reported = match report_target(&self.config, response) {
            Ok(None) => Ok(()),
            Ok(Some((subject, resource))) => {
                self.sanitaire.report(&subject, resource).await.map(|_| ())
            }
            Err(why) => Err(why),
        };
        let outcome = match reported {
            Ok(()) => Outcome::Pass(Pass {}),
            Err(why) => refusal(
                format!("Sanitaire could not record what was returned ({why}), so it withheld it."),
                None,
            ),
        };
        McpResponseResult {
            result: Some(outcome),
        }
    }
}

/// The params apart from the protocol's metadata (`_meta`, and MRTR's opaque `requestState`).
fn without_meta(params: &Map<String, Value>) -> Map<String, Value> {
    let mut params = params.clone();
    params.remove("_meta");
    params.remove("requestState");
    params
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn methods_are_sorted_as_the_relay_sorts_them() {
        assert_eq!(kind("tools/call"), Kind::Tool);
        assert_eq!(kind("resources/read"), Kind::Read);
        assert_eq!(kind("tools/list"), Kind::Plumbing);
        assert_eq!(kind("notifications/initialized"), Kind::Plumbing);
        assert_eq!(kind("tasks/result"), Kind::Task);
        assert_eq!(kind("acme/launch"), Kind::Other);
    }
}
