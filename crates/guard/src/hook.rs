//! Claude Code's hook protocol: the JSON that arrives on standard input, and how the guard answers.
//!
//! The guard only ever exits with 0 or 2. Claude Code treats any other exit code as a non-blocking
//! error and lets the action through, so a policy hook that exits 1 fails open. A denial is
//! printed as JSON *and* signalled with exit code 2: Claude Code blocks on exit code 2 even if it
//! cannot read the JSON, and uses the JSON's reason when it can. Events that cannot block (stop,
//! session start and end, results of tools that already ran) never get exit code 2, because on
//! `Stop` it would keep the agent running.

use serde::Deserialize;
use serde_json::{Value, json};

/// The hook events the guard handles.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// A session started, resumed, was cleared or compacted.
    SessionStart,
    /// A tool call is about to run.
    PreToolUse,
    /// A tool call succeeded.
    PostToolUse,
    /// A tool call failed.
    PostToolUseFailure,
    /// A subagent started.
    SubagentStart,
    /// A subagent finished.
    SubagentStop,
    /// The main agent finished its turn.
    Stop,
    /// The turn ended on an API error.
    StopFailure,
    /// The session ended.
    SessionEnd,
    /// An event the guard does not handle.
    Other(String),
}

impl Event {
    /// The event named `name`.
    #[must_use]
    pub fn from_name(name: &str) -> Self {
        match name {
            "SessionStart" => Self::SessionStart,
            "PreToolUse" => Self::PreToolUse,
            "PostToolUse" => Self::PostToolUse,
            "PostToolUseFailure" => Self::PostToolUseFailure,
            "SubagentStart" => Self::SubagentStart,
            "SubagentStop" => Self::SubagentStop,
            "Stop" => Self::Stop,
            "StopFailure" => Self::StopFailure,
            "SessionEnd" => Self::SessionEnd,
            other => Self::Other(other.to_owned()),
        }
    }

    /// The event's name in hook output.
    #[must_use]
    pub fn name(&self) -> &str {
        match self {
            Self::SessionStart => "SessionStart",
            Self::PreToolUse => "PreToolUse",
            Self::PostToolUse => "PostToolUse",
            Self::PostToolUseFailure => "PostToolUseFailure",
            Self::SubagentStart => "SubagentStart",
            Self::SubagentStop => "SubagentStop",
            Self::Stop => "Stop",
            Self::StopFailure => "StopFailure",
            Self::SessionEnd => "SessionEnd",
            Self::Other(name) => name,
        }
    }

    /// Whether an unknown event should be treated as one that can block a tool call. Failing
    /// closed means assuming so.
    fn may_block_tools(&self) -> bool {
        matches!(self, Self::PreToolUse | Self::Other(_))
    }
}

/// An MCP server's identity, as Claude Code reports it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct McpServer {
    /// The server's configured name.
    #[serde(default)]
    pub name: String,
    /// Where its definition came from: `user`, `project`, `plugin`, `sdk`, ….
    #[serde(default)]
    pub source: Option<String>,
}

/// A hook's input. Unknown fields are ignored, because Claude Code adds fields over time.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct Input {
    /// The session.
    pub session_id: String,
    /// The event.
    pub hook_event_name: String,
    /// The session transcript.
    #[serde(default)]
    pub transcript_path: Option<String>,
    /// The working directory.
    #[serde(default)]
    pub cwd: Option<String>,
    /// `default`, `plan`, `acceptEdits`, `auto`, `dontAsk` or `bypassPermissions`.
    #[serde(default)]
    pub permission_mode: Option<String>,
    /// The subagent the event fired in, if any.
    #[serde(default)]
    pub agent_id: Option<String>,
    /// The subagent's type.
    #[serde(default)]
    pub agent_type: Option<String>,
    /// The tool.
    #[serde(default)]
    pub tool_name: Option<String>,
    /// The tool's input.
    #[serde(default)]
    pub tool_input: Value,
    /// The tool call.
    #[serde(default)]
    pub tool_use_id: Option<String>,
    /// The tool's result (`PostToolUse`).
    #[serde(default)]
    pub tool_response: Value,
    /// The tool's error (`PostToolUseFailure`).
    #[serde(default)]
    pub error: Option<String>,
    /// Why the session started: `startup`, `resume`, `clear`, `compact` or `fork`.
    #[serde(default)]
    pub source: Option<String>,
    /// The MCP server of an MCP tool.
    #[serde(default)]
    pub mcp_server: Option<McpServer>,
}

impl Input {
    /// Parses a hook's standard input.
    ///
    /// # Errors
    /// Fails if the input is not a JSON object with `session_id` and `hook_event_name`.
    pub fn parse(text: &str) -> Result<Self, String> {
        let input: Self = serde_json::from_str(text).map_err(|error| error.to_string())?;
        if input.session_id.is_empty() {
            return Err("session_id is empty".to_owned());
        }
        Ok(input)
    }

    /// The event.
    #[must_use]
    pub fn event(&self) -> Event {
        Event::from_name(&self.hook_event_name)
    }
}

/// What the guard decided.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Outcome {
    /// The decision on a tool call.
    pub decision: Decision,
    /// Context added to Claude's conversation.
    pub context: Option<String>,
    /// A message shown to the user.
    pub notice: Option<String>,
}

/// The decision on a tool call.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Decision {
    /// No objection: the normal permission flow continues. The guard never approves on its own,
    /// so it never answers `allow`.
    #[default]
    Continue,
    /// Block the call; the reason goes to Claude.
    Deny(String),
    /// Ask the user in Claude Code's permission prompt, showing the reason.
    Ask(String),
}

/// A rendered answer: what to print and how to exit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rendered {
    /// Standard output: one JSON object, or nothing.
    pub stdout: String,
    /// Standard error.
    pub stderr: String,
    /// 0 or 2.
    pub exit_code: i32,
}

/// Renders `outcome` for `event`.
#[must_use]
pub fn render(event: &Event, outcome: &Outcome) -> Rendered {
    let mut output = serde_json::Map::new();
    let mut specific = serde_json::Map::new();
    let mut stderr = String::new();
    let mut exit_code = 0;
    let carries_context = matches!(
        event,
        Event::PreToolUse
            | Event::PostToolUse
            | Event::PostToolUseFailure
            | Event::SessionStart
            | Event::SubagentStart
    );
    match (&outcome.decision, event) {
        (Decision::Deny(reason), Event::PreToolUse) => {
            specific.insert("permissionDecision".into(), json!("deny"));
            specific.insert("permissionDecisionReason".into(), json!(reason));
            stderr = reason.clone();
            exit_code = 2;
        }
        (Decision::Ask(reason), Event::PreToolUse) => {
            specific.insert("permissionDecision".into(), json!("ask"));
            specific.insert("permissionDecisionReason".into(), json!(reason));
        }
        _ => {}
    }
    if let Some(context) = &outcome.context
        && carries_context
    {
        specific.insert("additionalContext".into(), json!(context));
    }
    if !specific.is_empty() {
        specific.insert("hookEventName".into(), json!(event.name()));
        output.insert("hookSpecificOutput".into(), Value::Object(specific));
    }
    if let Some(notice) = &outcome.notice {
        output.insert("systemMessage".into(), json!(notice));
    }
    Rendered {
        stdout: if output.is_empty() {
            String::new()
        } else {
            Value::Object(output).to_string()
        },
        stderr,
        exit_code,
    }
}

/// Renders a failure. On an event that can block a tool call (or one the guard could not even
/// identify) the call is denied; elsewhere the user is warned and nothing is blocked.
#[must_use]
pub fn render_failure(event: &Event, error: &str) -> Rendered {
    if event.may_block_tools() {
        let reason = format!(
            "sanitaire guard could not check this action ({error}), so it is blocked: the guard \
             fails closed. Ask the user to run `sanitaire guard doctor`."
        );
        render(
            &Event::PreToolUse,
            &Outcome {
                decision: Decision::Deny(reason),
                context: None,
                notice: Some(format!("sanitaire guard failed: {error}")),
            },
        )
    } else {
        render(
            event,
            &Outcome {
                decision: Decision::Continue,
                context: None,
                notice: Some(format!(
                    "sanitaire guard failed on {} ({error}). High-impact actions stay blocked \
                     for this session until `sanitaire guard doctor` passes.",
                    event.name()
                )),
            },
        )
    }
}

/// The event named in raw input, even when the rest of it does not parse, so a failure is
/// rendered for the right event.
#[must_use]
pub fn sniff_event(text: &str) -> Event {
    serde_json::from_str::<Value>(text)
        .ok()
        .and_then(|value| {
            value
                .get("hook_event_name")
                .and_then(Value::as_str)
                .map(Event::from_name)
        })
        .unwrap_or_else(|| Event::Other(String::new()))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn denials_exit_two_with_json() {
        let rendered = render(
            &Event::PreToolUse,
            &Outcome {
                decision: Decision::Deny("no".into()),
                context: None,
                notice: Some("blocked".into()),
            },
        );
        assert_eq!(rendered.exit_code, 2);
        let output: Value = serde_json::from_str(&rendered.stdout).unwrap();
        assert_eq!(output["hookSpecificOutput"]["permissionDecision"], "deny");
        assert_eq!(output["hookSpecificOutput"]["hookEventName"], "PreToolUse");
        assert_eq!(output["systemMessage"], "blocked");
        assert_eq!(rendered.stderr, "no");
    }

    #[test]
    fn asking_and_continuing_exit_zero() {
        let ask = render(
            &Event::PreToolUse,
            &Outcome {
                decision: Decision::Ask("sure?".into()),
                ..Outcome::default()
            },
        );
        assert_eq!(ask.exit_code, 0);
        assert!(ask.stdout.contains("\"ask\""));
        let silent = render(&Event::PreToolUse, &Outcome::default());
        assert_eq!((silent.exit_code, silent.stdout.as_str()), (0, ""));
        let context = render(
            &Event::PostToolUse,
            &Outcome {
                context: Some("exposed".into()),
                ..Outcome::default()
            },
        );
        assert!(context.stdout.contains("additionalContext"));
    }

    #[test]
    fn failures_block_only_where_blocking_is_safe() {
        assert_eq!(render_failure(&Event::PreToolUse, "boom").exit_code, 2);
        assert_eq!(
            render_failure(&Event::Other(String::new()), "boom").exit_code,
            2
        );
        let stop = render_failure(&Event::Stop, "boom");
        assert_eq!(stop.exit_code, 0);
        assert!(stop.stdout.contains("systemMessage"));
        assert_eq!(sniff_event(r#"{"hook_event_name":"Stop"}"#), Event::Stop);
        assert_eq!(sniff_event("not json"), Event::Other(String::new()));
    }

    #[test]
    fn parses_inputs_and_ignores_unknown_fields() {
        let input = Input::parse(
            r#"{"session_id":"s","hook_event_name":"PreToolUse","tool_name":"Bash",
                "tool_input":{"command":"ls"},"future_field":1}"#,
        )
        .unwrap();
        assert_eq!(input.event(), Event::PreToolUse);
        assert_eq!(input.tool_input["command"], "ls");
        assert!(Input::parse(r#"{"hook_event_name":"PreToolUse"}"#).is_err());
        assert!(Input::parse(r#"{"session_id":"","hook_event_name":"PreToolUse"}"#).is_err());
    }
}
