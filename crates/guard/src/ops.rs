//! Operator commands: what a person runs in a terminal, outside the agent.
//!
//! Approving and releasing change what an agent may do, so the CLI asks for them only from an
//! interactive terminal, and the hook denies any agent command that tries to run them.

use sanitaire_kernel::{Kernel, evidence};
use sanitaire_schema::{Checkpoint, EventBody, LogEntry, Rung, Seiqr, Verdict};
use serde::Serialize;
use serde_json::{Value, json};

use crate::{
    engine::{self, Env, Session},
    session::{Agent, Approval, ApprovalState, Exposure, LedgerEntry, State, Stats},
};

/// A session, summarized for `sanitaire guard status`.
#[derive(Debug, Clone, Serialize)]
pub struct Report {
    /// The Claude Code session.
    pub session: String,
    /// The project directory.
    pub project: String,
    /// When the guard first saw it.
    pub created_ms: u64,
    /// When it last changed.
    pub updated_ms: u64,
    /// Agents and their compartments.
    pub agents: Vec<(String, Agent)>,
    /// Why agents are exposed.
    pub exposures: Vec<Exposure>,
    /// Approval requests still waiting.
    pub pending: Vec<Approval>,
    /// Credentials whose revocation the kernel requested.
    pub revocations: Vec<String>,
    /// Decisions that denied or escalated, newest last: action, resource, verdict, reasons.
    pub blocked: Vec<Value>,
    /// Untrusted paths.
    pub taints: Vec<String>,
    /// Entries in the evidence log.
    pub log_entries: usize,
    /// Problems with the log: chain, checkpoint, or replay. Empty when it verifies.
    pub problems: Vec<String>,
    /// Whether a signed checkpoint covers the log.
    pub checkpointed: bool,
    /// Counters.
    pub stats: Stats,
    /// Set when the guard failed to record something.
    pub degraded: Option<String>,
}

impl Report {
    /// The main conversation's compartment.
    #[must_use]
    pub fn compartment(&self) -> Seiqr {
        self.agents
            .iter()
            .find(|(_, agent)| agent.agent_id.is_none())
            .map_or(Seiqr::Susceptible, |(_, agent)| agent.compartment)
    }
}

/// Session ids, most recently updated first.
#[must_use]
pub fn sessions(env: &Env) -> Vec<String> {
    env.store()
        .sessions()
        .into_iter()
        .map(|(session, _)| session)
        .collect()
}

/// The evidence log of a session, read under its lock.
///
/// # Errors
/// Fails if the session cannot be locked or its log read.
pub fn log(env: &Env, session: &str) -> Result<Vec<LogEntry>, String> {
    env.store().lock(session)?.read_log()
}

/// What is wrong with the session's snapshot: the hot path resumes from it instead of replaying
/// the log, so it must rebuild exactly the state the whole log does. A snapshot that does not
/// apply is only a cache miss, unless its authenticated entry is missing from the log.
fn snapshot_problems(
    locked: &crate::store::Locked,
    config: sanitaire_schema::KernelConfig,
    full: &Kernel,
) -> Vec<String> {
    let Some(stored) = locked.read_snapshot() else {
        return Vec::new();
    };
    let seq = stored.snapshot.seq;
    let tail = match locked.read_log_after(stored.line_start, stored.line_end) {
        Ok(found) => found,
        Err(_) if full.log_head().is_none_or(|head| head.seq < seq) => {
            return vec![format!(
                "the log ends before entry {seq}, which its snapshot follows: entries may have been removed"
            )];
        }
        Err(_) => return Vec::new(),
    };
    let Ok(resumed) = sanitaire_kernel::KernelBuilder::new(config).resume_from_snapshot(
        stored.snapshot,
        tail.0,
        tail.1,
    ) else {
        return Vec::new();
    };
    let state = |kernel: &Kernel| {
        kernel
            .snapshot()
            .and_then(|snapshot| snapshot.state_json())
            .ok()
    };
    if state(&resumed) == state(full) {
        Vec::new()
    } else {
        vec!["the session's snapshot does not match its log".to_owned()]
    }
}

/// Summarizes a session and verifies its log: the hash chain, the signed checkpoint if the
/// session ended, and a full replay through the kernel.
///
/// # Errors
/// Fails if the session does not exist or cannot be read.
pub fn report(env: &Env, session: &str) -> Result<Report, String> {
    let store = env.store();
    let locked = store.lock(session)?;
    let state: State = locked
        .read_state()?
        .ok_or_else(|| format!("no session {session}"))?;
    let entries = locked.read_log()?;
    let mut problems = evidence::verify_chain(&entries);
    let mut checkpointed = false;
    if let Ok(text) = std::fs::read_to_string(locked.dir().join("checkpoint.json")) {
        let document: Value = serde_json::from_str(&text).map_err(|error| error.to_string())?;
        let checkpoint: Checkpoint = serde_json::from_value(document["checkpoint"].clone())
            .map_err(|error| error.to_string())?;
        let key =
            evidence::parse_public_key(document["checkpoint_key"].as_str().unwrap_or_default())
                .map_err(|error| error.to_string())?;
        let covered = usize::try_from(checkpoint.seq)
            .unwrap_or(usize::MAX)
            .min(entries.len());
        problems.extend(evidence::verify_checkpoint(
            &checkpoint,
            &entries[..covered],
            &key,
        ));
        checkpointed = problems.is_empty();
    }
    let config = env.config(&state.project)?;
    let kernel_config = engine::kernel_config(&store, session, &config)?;
    if problems.is_empty() {
        match Kernel::resume(kernel_config.clone(), entries.clone()) {
            Ok(full) => problems.extend(snapshot_problems(&locked, kernel_config, &full)),
            Err(error) => problems.push(error.to_string()),
        }
    }
    let mut revocations = Vec::new();
    let mut blocked = Vec::new();
    for entry in &entries {
        match &entry.event.body {
            EventBody::RevocationRequested { credential, .. } => {
                revocations.push(credential.0.trim_start_matches("credential://").to_owned());
            }
            EventBody::Decision {
                action,
                resource,
                verdict,
                reasons,
                ..
            } if *verdict != Verdict::Allow => blocked.push(json!({
                "seq": entry.seq,
                "action": action,
                "resource": resource,
                "verdict": verdict,
                "reasons": reasons,
            })),
            _ => {}
        }
    }
    Ok(Report {
        session: session.to_owned(),
        project: state.project.clone(),
        created_ms: state.created_ms,
        updated_ms: state.updated_ms,
        agents: state.agents.clone().into_iter().collect(),
        exposures: state.exposures.clone(),
        pending: state
            .approvals
            .values()
            .filter(|approval| {
                approval.state == ApprovalState::Pending && approval.expires_ms > env.now_ms
            })
            .cloned()
            .collect(),
        revocations,
        blocked,
        taints: state.taints.keys().cloned().collect(),
        log_entries: entries.len(),
        problems,
        checkpointed,
        stats: state.stats.clone(),
        degraded: state.degraded.clone(),
    })
}

/// Approval requests still waiting, across sessions, newest first.
#[must_use]
pub fn pending_approvals(env: &Env) -> Vec<(String, Approval)> {
    let store = env.store();
    let mut pending = Vec::new();
    for session in sessions(env) {
        if let Ok(Some(state)) = store.peek::<State>(&session) {
            for approval in state.approvals.into_values() {
                if approval.state == ApprovalState::Pending && approval.expires_ms > env.now_ms {
                    pending.push((session.clone(), approval));
                }
            }
        }
    }
    pending.sort_by_key(|(_, approval)| std::cmp::Reverse(approval.requested_ms));
    pending
}

/// Finds the session holding a pending approval with `code`.
#[must_use]
pub fn find_approval(env: &Env, code: &str) -> Option<(String, Approval)> {
    pending_approvals(env)
        .into_iter()
        .find(|(_, approval)| approval.code == code)
}

/// Grants approval `code`: records the endorsement in that session's evidence log, bound to the
/// action's hash. The agent can then retry exactly that action, once.
///
/// # Errors
/// Fails if no session holds a pending approval with that code, or the session cannot be
/// updated.
pub fn approve(env: &Env, code: &str) -> Result<(String, Approval), String> {
    approve_via(env, code, "terminal")
}

/// As [`approve`], recording `via` (`terminal`, `tui`) as how the person approved: the
/// endorsement's validator becomes `human-approval:<via>`.
///
/// # Errors
/// As [`approve`].
pub fn approve_via(env: &Env, code: &str, via: &str) -> Result<(String, Approval), String> {
    let (session, _) = find_approval(env, code)
        .ok_or_else(|| format!("no pending approval {code} (it may have expired or been used)"))?;
    let mut open = open(env, &session)?;
    let approval = open.grant(env, code, via)?;
    open.commit(
        env,
        json!({ "at_ms": env.now_ms, "event": "approve", "code": code }),
    )?;
    Ok((session, approval))
}

/// Releases a session after an operator's review: every exposed or infected agent is contained
/// and released into a fresh epoch. Its context still holds what it read; prefer `/clear`.
///
/// # Errors
/// Fails if the session cannot be opened or the kernel rejects a transition.
pub fn release(env: &Env, session: &str) -> Result<Vec<String>, String> {
    let mut open = open(env, session)?;
    let released = open.reset(
        "sanitaire-guard:operator",
        Rung::CredentialRevoke,
        "operator_review",
        "an operator reviewed the session and rotated any credentials it held",
    )?;
    open.commit(
        env,
        json!({ "at_ms": env.now_ms, "event": "release", "released": released }),
    )?;
    Ok(released)
}

fn open(env: &Env, session: &str) -> Result<Session, String> {
    let state: State = env
        .store()
        .peek(session)?
        .ok_or_else(|| format!("no session {session}"))?;
    let places = env.places_for(&state.project);
    let config = env.config(&state.project)?;
    Session::open_id(env, session, None, config, places)
}

/// Files that exposed sessions wrote in a project.
#[must_use]
pub fn taints(env: &Env, project: &str) -> Vec<LedgerEntry> {
    env.store().taint_ledger(project)
}

/// Clears taint ledger entries for `paths` (all of them when empty) after a person reviewed the
/// files. Returns how many were cleared.
///
/// # Errors
/// Fails if the ledger cannot be rewritten.
pub fn clear_taints(env: &Env, project: &str, paths: &[String]) -> Result<usize, String> {
    let store = env.store();
    let entries: Vec<LedgerEntry> = store.taint_ledger(project);
    let (cleared, kept): (Vec<_>, Vec<_>) = entries.into_iter().partition(|entry| {
        paths.is_empty()
            || paths
                .iter()
                .any(|path| crate::paths::under(&entry.path, path))
    });
    store.write_taints(project, &kept)?;
    Ok(cleared.len())
}
