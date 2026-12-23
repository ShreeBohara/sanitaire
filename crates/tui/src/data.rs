//! What the TUI shows, read from the guard's state directory.
//!
//! Nothing here takes a session's lock: `session.json` is replaced atomically and the logs are only
//! appended to, so watching never slows a hook down. A line that is still being appended when it
//! is read does not parse, and is picked up on the next read.

use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::time::SystemTime;

use sanitaire_guard::{
    Env,
    engine::{BROKER_CREDENTIALS, PRINCIPAL, main_agent},
    session::{Approval, ApprovalState, LedgerEntry, State},
};
use sanitaire_schema::{EdgeKind, EventBody, Integrity, LogEntry, Seiqr, Verdict};

use crate::theme::{severity, word};

/// How many sessions the list holds, most recently updated first.
pub const MAX_SESSIONS: usize = 200;
const MAX_MOMENTS: usize = 400;
const MAX_STOPPED: usize = 200;

/// A session, as the guard last wrote it.
#[derive(Debug, Clone)]
pub struct SessionView {
    /// The session directory's name, which the guard's commands take.
    pub key: String,
    /// The guard's bookkeeping.
    pub state: State,
    modified: SystemTime,
}

impl SessionView {
    /// The main conversation's compartment.
    #[must_use]
    pub fn main(&self) -> Seiqr {
        self.state
            .agents
            .values()
            .find(|agent| agent.agent_id.is_none())
            .map_or(Seiqr::Susceptible, |agent| agent.compartment)
    }

    /// The worst compartment of any agent in the session.
    #[must_use]
    pub fn worst(&self) -> Seiqr {
        self.state
            .agents
            .values()
            .map(|agent| agent.compartment)
            .max_by_key(|state| severity(*state))
            .unwrap_or(Seiqr::Susceptible)
    }

    /// Approval requests still waiting for a person, newest first.
    #[must_use]
    pub fn waiting(&self, now_ms: u64) -> Vec<&Approval> {
        let mut waiting: Vec<&Approval> = self
            .state
            .approvals
            .values()
            .filter(|approval| {
                approval.state == ApprovalState::Pending && approval.expires_ms > now_ms
            })
            .collect();
        waiting.sort_by_key(|approval| std::cmp::Reverse(approval.requested_ms));
        waiting
    }

    /// A node's name for people: `main`, a subagent's type and id, a URL, a path.
    #[must_use]
    pub fn label(&self, node: &str) -> String {
        if node == main_agent(&self.state.session_id) {
            return "main".to_owned();
        }
        if node == PRINCIPAL {
            return "you".to_owned();
        }
        if let Some(agent) = self.state.agents.get(node)
            && let Some(id) = &agent.agent_id
        {
            return format!(
                "{} {}",
                agent.agent_type.as_deref().unwrap_or("subagent"),
                short(id)
            );
        }
        if let Some(path) = node.strip_prefix("credential://file") {
            return path.to_owned();
        }
        if let Some(name) = node.strip_prefix("credential://env/") {
            return format!("${name}");
        }
        if let Some(program) = node.strip_prefix("credential://cli/") {
            return format!("{program}'s credentials");
        }
        ["feed://", "tool://", "file://", "credential://", "agent://"]
            .iter()
            .find_map(|prefix| node.strip_prefix(prefix))
            .unwrap_or(node)
            .to_owned()
    }
}

/// Every session, most recently updated first.
#[derive(Debug, Clone, Default)]
pub struct Sessions {
    /// The sessions.
    pub list: Vec<SessionView>,
}

impl Sessions {
    /// Reads the sessions, reusing what `previous` read for sessions whose file has not changed.
    #[must_use]
    pub fn load(env: &Env, previous: &Self) -> Self {
        let store = env.store();
        let cached: HashMap<&str, &SessionView> = previous
            .list
            .iter()
            .map(|view| (view.key.as_str(), view))
            .collect();
        let mut list = Vec::new();
        for (key, modified) in store.sessions().into_iter().take(MAX_SESSIONS) {
            if let Some(view) = cached
                .get(key.as_str())
                .filter(|view| view.modified == modified)
            {
                list.push((*view).clone());
            } else if let Ok(Some(state)) = store.peek::<State>(&key) {
                list.push(SessionView {
                    key,
                    state,
                    modified,
                });
            }
        }
        list.sort_by(|a, b| {
            b.state
                .updated_ms
                .cmp(&a.state.updated_ms)
                .then_with(|| a.key.cmp(&b.key))
        });
        Self { list }
    }
}

/// A call the guard stopped, or something a person did, from the session's journal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stopped {
    /// When, in milliseconds since the Unix epoch.
    pub at_ms: u64,
    /// `held`, `denied`, `sent to you`, `approved` or `released`.
    pub what: &'static str,
    /// The agent's node, for a stopped call.
    pub agent: String,
    /// The tool.
    pub tool: String,
    /// What the call did.
    pub call: String,
    /// Why it was stopped.
    pub reason: String,
}

/// One entry of the evidence log, for people.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Moment {
    /// When, by the kernel's clock.
    pub at_ms: u64,
    /// What happened.
    pub text: String,
    /// The compartment it moved an agent into, for coloring.
    pub state: Option<Seiqr>,
    /// How it reads: an ordinary step, something that went wrong, something a person did.
    pub tone: Tone,
}

/// How a line reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    /// Routine.
    Quiet,
    /// Worth a look.
    Normal,
    /// Waiting for a person.
    Waiting,
    /// Refused.
    Refused,
    /// Done by a person, or set right.
    Good,
}

/// How far the broker got with revoking a credential.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Standing {
    /// A probe showed it dead.
    Dead,
    /// Closed without proof, and why.
    Unproven(String),
    /// Not settled yet.
    Open,
}

/// The selected session's journal, evidence log and project ledger.
#[derive(Debug, Clone, Default)]
pub struct Detail {
    /// The session directory's name.
    pub key: String,
    stamp: (u64, u64, u64),
    /// Calls the guard stopped and what people did, newest first.
    pub stopped: Vec<Stopped>,
    /// The evidence log, newest first.
    pub timeline: Vec<Moment>,
    /// Credentials whose revocation the guard requested and nobody revokes for you: rotate them.
    pub revocations: Vec<String>,
    /// Credentials the broker issued and revokes itself, and how far it got with each.
    pub brokered: Vec<(String, Standing)>,
    /// Why the evidence log cannot be read, if it cannot: then nothing here is taken from it.
    pub log_problem: Option<String>,
    /// How many entries the evidence log has.
    pub log_entries: usize,
    /// Files exposed sessions wrote in the session's project, any session.
    pub ledger: Vec<LedgerEntry>,
}

impl Detail {
    /// Reads the session's files, or returns `previous` if none of them changed.
    #[must_use]
    pub fn load(env: &Env, view: &SessionView, previous: Option<Self>) -> Self {
        let store = env.store();
        let directory = store.session_dir(&view.key);
        let ledger_path = store.project_dir(&view.state.project).join("taint.jsonl");
        let size = |path: &Path| fs::metadata(path).map_or(0, |metadata| metadata.len());
        let stamp = (
            size(&directory.join("log.jsonl")),
            size(&directory.join("journal.jsonl")),
            size(&ledger_path),
        );
        if let Some(previous) =
            previous.filter(|previous| previous.key == view.key && previous.stamp == stamp)
        {
            return previous;
        }
        let (entries, log_problem) = match log(&directory.join("log.jsonl")) {
            Ok(entries) => (entries, None),
            Err(problem) => (Vec::new(), Some(problem)),
        };
        let mut timeline = Vec::new();
        let mut revocations = Vec::new();
        let mut brokered: Vec<(String, Standing)> = Vec::new();
        for entry in &entries {
            match &entry.event.body {
                EventBody::RevocationRequested { credential, .. }
                    if credential.0.starts_with(BROKER_CREDENTIALS) =>
                {
                    brokered.push((credential.0.clone(), Standing::Open));
                }
                EventBody::RevocationRequested { credential, .. } => {
                    revocations.push(view.label(&credential.0));
                }
                EventBody::RevocationProbed {
                    credential,
                    verified: true,
                    ..
                } => {
                    for (revoked, standing) in &mut brokered {
                        if *revoked == credential.0 {
                            *standing = Standing::Dead;
                        }
                    }
                }
                EventBody::RevocationClosed {
                    credential, detail, ..
                } => {
                    for (revoked, standing) in &mut brokered {
                        if *revoked == credential.0 && *standing != Standing::Dead {
                            *standing = Standing::Unproven(detail.clone());
                        }
                    }
                }
                _ => {}
            }
            if let Some(moment) = moment(view, entry) {
                timeline.push(moment);
            }
        }
        timeline.reverse();
        timeline.truncate(MAX_MOMENTS);
        let mut stopped: Vec<Stopped> =
            lines::<serde_json::Value>(&directory.join("journal.jsonl"))
                .iter()
                .filter_map(stopped)
                .collect();
        stopped.reverse();
        stopped.truncate(MAX_STOPPED);
        Self {
            key: view.key.clone(),
            stamp,
            stopped,
            timeline,
            revocations,
            brokered,
            log_problem,
            log_entries: entries.len(),
            ledger: store.taint_ledger(&view.state.project),
        }
    }
}

/// The evidence log. An entry this build cannot read, such as an event of a kind it does not
/// know, refuses the whole log: skipping it would show a history with a hole in it.
fn log(path: &Path) -> Result<Vec<LogEntry>, String> {
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error.to_string()),
    };
    // What follows the last newline is an entry still being written.
    let whole = text.rfind('\n').map_or("", |end| &text[..end]);
    whole
        .lines()
        .enumerate()
        .filter(|(_, line)| !line.trim().is_empty())
        .map(|(number, line)| {
            serde_json::from_str(line).map_err(|error| format!("line {}: {error}", number + 1))
        })
        .collect()
}

/// The lines of a JSON Lines file that parse.
fn lines<T: serde::de::DeserializeOwned>(path: &Path) -> Vec<T> {
    fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .filter_map(|line| serde_json::from_str(line).ok())
        .collect()
}

fn stopped(record: &serde_json::Value) -> Option<Stopped> {
    let text = |field: &str| record[field].as_str().unwrap_or_default().to_owned();
    let at_ms = record["at_ms"].as_u64().unwrap_or_default();
    match record["event"].as_str()? {
        "PreToolUse" => {
            let decision = record["decision"].as_str()?;
            let reason = text("reason");
            let what = match decision {
                "ask" => "sent to you",
                "deny" if reason.contains("sanitaire guard approve") => "held",
                "deny" => "denied",
                _ => return None,
            };
            let tool = text("tool");
            let call = record["call"]
                .as_str()
                .map_or_else(|| tool.clone(), str::to_owned);
            Some(Stopped {
                at_ms,
                what,
                agent: text("agent"),
                tool,
                call,
                reason: trim_reason(&reason),
            })
        }
        "approve" => Some(Stopped {
            at_ms,
            what: "approved",
            agent: String::new(),
            tool: String::new(),
            call: format!("approval {}", text("code")),
            reason: String::new(),
        }),
        "release" => Some(Stopped {
            at_ms,
            what: "released",
            agent: String::new(),
            tool: String::new(),
            call: "the session, after review".to_owned(),
            reason: String::new(),
        }),
        _ => None,
    }
}

/// A reason without the guard's name in front, and without the instructions meant for the agent.
#[must_use]
pub fn trim_reason(reason: &str) -> String {
    let reason = reason
        .trim_start_matches("sanitaire guard held this call: ")
        .trim_start_matches("sanitaire guard: ")
        .trim_start_matches("sanitaire guard ");
    let cut = [" Ask the user to run", " Approve only if", " (Or run"]
        .iter()
        .filter_map(|marker| reason.find(marker))
        .min()
        .unwrap_or(reason.len());
    reason[..cut].trim().to_owned()
}

fn moment(view: &SessionView, entry: &LogEntry) -> Option<Moment> {
    let at_ms = entry.event.hlc.wall_ms;
    let label = |node: &sanitaire_schema::NodeId| view.label(&node.0);
    let make = |text: String, state: Option<Seiqr>, tone: Tone| {
        Some(Moment {
            at_ms,
            text,
            state,
            tone,
        })
    };
    match &entry.event.body {
        EventBody::StateChanged {
            node,
            from,
            to,
            reason,
            ..
        } => make(
            format!(
                "{}: {} → {} · {reason}",
                label(node),
                word(*from),
                word(*to)
            ),
            Some(*to),
            Tone::Normal,
        ),
        EventBody::EdgeRecorded {
            from,
            to,
            kind,
            label: data,
        } => match kind {
            EdgeKind::Reads if data.integrity == Integrity::Untrusted => make(
                format!("{} read untrusted content from {}", label(to), label(from)),
                None,
                Tone::Waiting,
            ),
            // You hand the main conversation its authority when the session starts; that is
            // not news.
            EdgeKind::Delegates if from.0 == PRINCIPAL => None,
            EdgeKind::Delegates => make(
                format!("{} started {}", label(from), label(to)),
                None,
                Tone::Normal,
            ),
            EdgeKind::Writes => make(
                format!("{} wrote {}", label(from), label(to)),
                None,
                Tone::Quiet,
            ),
            _ => None,
        },
        EventBody::Decision {
            subject,
            action,
            resource,
            verdict,
            reasons,
            ..
        } => {
            let what = match action.as_str() {
                "request_credential" => "the credential ",
                "mint_credential" => "minting a credential for ",
                _ => "",
            };
            let target = resource
                .as_ref()
                .map(&label)
                .unwrap_or_else(|| action.clone());
            let why = if reasons.is_empty() {
                String::new()
            } else {
                format!(" ({})", reasons.join(", "))
            };
            let who = label(subject);
            match verdict {
                Verdict::Allow => make(format!("{who}: allowed {what}{target}"), None, Tone::Quiet),
                Verdict::Deny => make(
                    format!("{who}: denied {what}{target}{why}"),
                    None,
                    Tone::Refused,
                ),
                Verdict::Escalate => make(
                    format!("{who}: {what}{target} needs a person{why}"),
                    None,
                    Tone::Waiting,
                ),
                Verdict::Transform => make(
                    format!("{who}: transformed {what}{target}"),
                    None,
                    Tone::Quiet,
                ),
            }
        }
        EventBody::EndorsementGranted { endorsement, .. } => make(
            format!(
                "you approved {} for {} ({})",
                endorsement.fields.join(", "),
                view.label(&endorsement.sink),
                endorsement.validator.trim_start_matches("human-approval:")
            ),
            None,
            Tone::Good,
        ),
        EventBody::RevocationRequested { credential, .. }
            if credential.0.starts_with(BROKER_CREDENTIALS) =>
        {
            make(
                format!("broker revoking {}", label(credential)),
                None,
                Tone::Normal,
            )
        }
        EventBody::RevocationRequested { credential, .. } => make(
            format!("rotate {}: revocation requested", label(credential)),
            None,
            Tone::Refused,
        ),
        EventBody::RevocationProbed {
            credential,
            observed,
            verified,
            ..
        } => make(
            format!("{} probed: {observed}", label(credential)),
            None,
            if *verified { Tone::Good } else { Tone::Refused },
        ),
        EventBody::RevocationClosed {
            credential, detail, ..
        } => make(
            format!("{} closed without proof: {detail}", label(credential)),
            None,
            Tone::Refused,
        ),
        EventBody::ContainmentAction { target, rung, .. } => make(
            format!("{} contained ({rung:?})", label(target)),
            Some(Seiqr::Quarantined),
            Tone::Normal,
        ),
        EventBody::Released { node, .. } => make(
            format!("{} released into a fresh epoch", label(node)),
            Some(Seiqr::Recovered),
            Tone::Good,
        ),
        EventBody::Delegated { actor, grants, .. }
            if !grants
                .iter()
                .any(|grant| grant.action == "*" && grant.resource == "*") =>
        {
            make(
                format!(
                    "{} may only: {}",
                    label(actor),
                    grants
                        .iter()
                        .map(|grant| format!("{} {}", grant.action, grant.resource))
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
                None,
                Tone::Quiet,
            )
        }
        EventBody::DelegationRevoked { reason, .. } => {
            make(format!("delegation revoked: {reason}"), None, Tone::Refused)
        }
        EventBody::NodeRegistered { .. } | EventBody::Delegated { .. } => None,
    }
}

/// The first eight characters of an id.
#[must_use]
pub fn short(id: &str) -> &str {
    id.char_indices().nth(8).map_or(id, |(at, _)| &id[..at])
}

/// A time as how long ago it was: `now`, `42 s`, `3 min`, `2 h`, `5 d`.
#[must_use]
pub fn ago(now_ms: u64, at_ms: u64) -> String {
    let seconds = now_ms.saturating_sub(at_ms) / 1000;
    match seconds {
        0..=4 => "now".to_owned(),
        5..=59 => format!("{seconds} s"),
        60..=3599 => format!("{} min", seconds / 60),
        3600..=86_399 => format!("{} h", seconds / 3600),
        _ => format!("{} d", seconds / 86_400),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ages_read_like_people_say_them() {
        let now = 10_000_000;
        assert_eq!(ago(now, now - 2_000), "now");
        assert_eq!(ago(now, now - 42_000), "42 s");
        assert_eq!(ago(now, now - 3 * 60_000), "3 min");
        assert_eq!(ago(now, now - 2 * 3_600_000), "2 h");
        assert_eq!(ago(now + 5 * 86_400_000, now), "5 d");
        assert_eq!(ago(now, now + 60_000), "now", "a time in the future is now");
    }

    #[test]
    fn reasons_lose_the_guard_name_and_the_instructions_for_the_agent() {
        assert_eq!(
            trim_reason(
                "sanitaire guard held this call: this session read untrusted content (x), and y. Ask the user to run `sanitaire guard approve 1a2b-3c4d` in a terminal."
            ),
            "this session read untrusted content (x), and y."
        );
        assert_eq!(
            trim_reason(
                "sanitaire guard: this deletes data. Approve only if you expected this. (Or run `sanitaire guard approve 1a2b-3c4d`.)"
            ),
            "this deletes data."
        );
        assert_eq!(short("a3f9c2e1-5b7d"), "a3f9c2e1");
        assert_eq!(short("abc"), "abc");
    }
}
