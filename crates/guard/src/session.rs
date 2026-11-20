//! The guard's bookkeeping for one session, kept beside the evidence log in `session.json`.
//!
//! The kernel's log holds the security state (who is exposed, what was decided, which
//! endorsements exist). This file holds what the guard needs between hook calls: which subagent
//! is which, reads whose results have not arrived yet, approval requests, and a summary of why
//! each agent is exposed for messages.

use std::collections::BTreeMap;

use sanitaire_schema::Seiqr;
use serde::{Deserialize, Serialize};

use crate::classify::Source;

/// Version of this file's format.
pub const FORMAT: u32 = 1;

/// An agent in the session: the main conversation or a subagent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Agent {
    /// The subagent id Claude Code reports, or `None` for the main conversation.
    pub agent_id: Option<String>,
    /// The subagent's type.
    pub agent_type: Option<String>,
    /// The node of the agent that started it.
    pub parent: Option<String>,
    /// Its compartment after the last hook call.
    pub compartment: Seiqr,
    /// The authority it was delegated (§5.5 of the semantics): from you for the main
    /// conversation, from its parent for a subagent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delegation: Option<Delegation>,
}

/// A delegation an agent holds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Delegation {
    /// The delegation token.
    pub token: String,
    /// When it expires, in milliseconds since the Unix epoch.
    pub expires_ms: u64,
    /// Every actor from the main conversation through this agent.
    pub chain: Vec<String>,
    /// Whether an agent was exposed, infected or quarantined when it handed this authority on.
    #[serde(default)]
    pub exposed: bool,
}

/// Why an agent is exposed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Exposure {
    /// The agent's node.
    pub agent: String,
    /// Where the untrusted content came from.
    pub source: String,
    /// The tool that read it.
    pub tool: String,
    /// When, in milliseconds since the Unix epoch.
    pub at_ms: u64,
}

/// A read whose result has not arrived: committed when the tool finishes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pending {
    /// The reading agent's node.
    pub agent: String,
    /// The tool.
    pub tool: String,
    /// What it reads.
    pub sources: Vec<PendingSource>,
}

/// One source of a pending read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingSource {
    /// The node data comes from: a feed, or a file an exposed agent wrote.
    pub node: String,
    /// Whether `node` is a file rather than a feed.
    pub file: bool,
    /// For messages.
    pub detail: String,
}

/// A subagent the guard expects to start.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Spawn {
    /// The node of the agent that asked for it.
    pub caller: String,
    /// The requested type.
    pub agent_type: String,
    /// The `Agent` tool call.
    pub tool_use_id: Option<String>,
}

/// A path whose content is untrusted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Taint {
    /// The node reads of it come from: the feed it was downloaded from, or the file's own node
    /// when an exposed agent wrote it.
    pub node: String,
    /// Whether `node` is a file node.
    pub file: bool,
    /// For messages.
    pub detail: String,
    /// When it was tainted.
    pub at_ms: u64,
}

/// Where an approval stands.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ApprovalState {
    /// Waiting for a person.
    Pending,
    /// Granted; the endorsement is in the evidence log.
    Granted {
        /// When.
        at_ms: u64,
        /// `prompt` (Claude Code's permission dialog) or `terminal`.
        via: String,
    },
    /// Used by the action it was bound to.
    Used {
        /// When.
        at_ms: u64,
    },
}

/// A sink an approval covers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Covered {
    /// The sink's node.
    pub sink: String,
    /// Its authority-bearing arguments.
    pub fields: Vec<String>,
}

/// A request for a person to approve one exact action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Approval {
    /// Short code for `sanitaire guard approve`.
    pub code: String,
    /// `sha256:` of the canonical action: session, tool and input.
    pub action: String,
    /// The requesting agent's node.
    pub agent: String,
    /// The tool.
    pub tool: String,
    /// What the action does.
    pub summary: String,
    /// Why it was held.
    pub reasons: Vec<String>,
    /// The sinks it covers.
    pub covers: Vec<Covered>,
    /// When it was requested.
    pub requested_ms: u64,
    /// When the request (and the approval, once granted) expires.
    pub expires_ms: u64,
    /// Where it stands.
    pub state: ApprovalState,
}

/// Counters for `sanitaire guard status`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stats {
    /// Tool calls the guard examined closely.
    pub checked: u64,
    /// Calls it denied.
    pub denied: u64,
    /// Calls it sent to the permission prompt.
    pub asked: u64,
    /// Approvals granted.
    pub approved: u64,
}

/// The bookkeeping.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct State {
    /// Format version.
    pub format: u32,
    /// The Claude Code session.
    pub session_id: String,
    /// The project directory.
    pub project: String,
    /// The transcript, for `sanitaire guard status`.
    pub transcript: Option<String>,
    /// When the guard first saw the session.
    pub created_ms: u64,
    /// When it last changed.
    pub updated_ms: u64,
    /// Agents by node.
    pub agents: BTreeMap<String, Agent>,
    /// Why agents are exposed, oldest first.
    pub exposures: Vec<Exposure>,
    /// Reads whose results have not arrived, by tool call.
    pub pending: BTreeMap<String, Pending>,
    /// Subagents asked for but not yet started.
    pub spawns: Vec<Spawn>,
    /// Untrusted paths: downloads, clones and files exposed agents wrote.
    pub taints: BTreeMap<String, Taint>,
    /// Approvals by code.
    pub approvals: BTreeMap<String, Approval>,
    /// Tool calls sent to the permission prompt: tool call id to approval code.
    pub prompted: BTreeMap<String, String>,
    /// Set when the guard could not record something; sinks are then denied.
    pub degraded: Option<String>,
    /// Counters.
    pub stats: Stats,
}

impl State {
    /// The taint covering `path`, if any: an exact entry or an enclosing directory.
    #[must_use]
    pub fn taint_of(&self, path: &str) -> Option<(&String, &Taint)> {
        self.taints
            .iter()
            .filter(|(tainted, _)| crate::paths::under(path, tainted))
            .max_by_key(|(tainted, _)| tainted.len())
    }

    /// Whether any taint lies inside `path` (for searches over a directory).
    #[must_use]
    pub fn taint_within(&self, path: &str) -> Option<(&String, &Taint)> {
        self.taint_of(path).or_else(|| {
            self.taints
                .iter()
                .find(|(tainted, _)| crate::paths::under(tainted, path))
        })
    }

    /// Whether an agent is exposed, infected or quarantined.
    #[must_use]
    pub fn compromised(&self, agent: &str) -> bool {
        self.agents.get(agent).is_some_and(|agent| {
            matches!(
                agent.compartment,
                Seiqr::Exposed | Seiqr::Infected | Seiqr::Quarantined
            )
        })
    }

    /// Feeds that exposed `agent`, for labels and messages.
    #[must_use]
    pub fn sources_of(&self, agent: &str) -> Vec<&Exposure> {
        self.exposures
            .iter()
            .filter(|exposure| exposure.agent == agent)
            .collect()
    }
}

/// A file an exposed session wrote, recorded per project so later sessions treat it as untrusted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerEntry {
    /// The file.
    pub path: String,
    /// The session that wrote it.
    pub session: String,
    /// Where that session's untrusted content came from.
    pub origin: String,
    /// When.
    pub at_ms: u64,
}

impl From<&Source> for PendingSource {
    fn from(source: &Source) -> Self {
        Self {
            node: source.feed.clone(),
            file: false,
            detail: source.detail.clone(),
        }
    }
}
