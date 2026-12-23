//! Operator commands: what a person runs in a terminal, outside the agent.
//!
//! Approving and releasing change what an agent may do, so the CLI asks for them only from an
//! interactive terminal, and the hook denies any agent command that tries to run them.

use std::collections::{BTreeMap, BTreeSet};

use sanitaire_kernel::{Kernel, Times, evidence};
use sanitaire_schema::{
    Checkpoint, DelegationFacts, EventBody, GateAction, GateRequest, LogEntry, NodeId, NodeKind,
    Rung, Seiqr, Sensitivity, Unproven, Verdict,
};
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
    /// Credentials whose revocation the kernel requested and nobody can revoke for you: rotate
    /// them.
    pub revocations: Vec<String>,
    /// Credentials the broker issued whose revocation was requested, and whether a probe has
    /// shown each one dead.
    pub brokered: Vec<(String, bool)>,
    /// Of those not shown dead, the ones whose revocation was closed without proof, and why.
    pub unproven: Vec<(String, String)>,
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
    /// Why the revocation of a credential the broker issued was closed without proof, if it was.
    #[must_use]
    pub fn unproven_because(&self, credential: &str) -> Option<&str> {
        self.unproven
            .iter()
            .find(|(node, _)| node == credential)
            .map(|(_, why)| why.as_str())
    }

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
    let mut brokered: Vec<(String, bool)> = Vec::new();
    let mut unproven: BTreeMap<String, String> = BTreeMap::new();
    let mut blocked = Vec::new();
    for entry in &entries {
        match &entry.event.body {
            EventBody::RevocationRequested { credential, .. }
                if credential.0.starts_with(engine::BROKER_CREDENTIALS) =>
            {
                brokered.push((credential.0.clone(), false));
            }
            EventBody::RevocationRequested { credential, .. } => {
                revocations.push(credential.0.trim_start_matches("credential://").to_owned());
            }
            EventBody::RevocationProbed {
                credential,
                verified: true,
                ..
            } => {
                unproven.remove(&credential.0);
                for (revoked, verified) in &mut brokered {
                    if revoked == &credential.0 {
                        *verified = true;
                    }
                }
            }
            EventBody::RevocationClosed {
                credential, detail, ..
            } => {
                unproven.insert(credential.0.clone(), detail.clone());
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
        brokered,
        unproven: unproven.into_iter().collect(),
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

// ----- Credentials the broker issues ------------------------------------------------------------

/// A credential the broker is about to mint for an agent of a session the guard knows (§6.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Issue {
    /// The session.
    pub session: String,
    /// The agent that will hold it; the session's main agent when `None`.
    pub holder: Option<String>,
    /// The configured credential it is minted under, e.g. `credential://broker/shop-push`.
    pub root: String,
    /// The new grant's own node, e.g. `credential://broker/shop-push/g-1f2e…`.
    pub grant: String,
    /// The grant it is minted from, when it is derived from another grant's authority. Its holder
    /// is the minter, and must be allowed to mint (`mint_credential`).
    pub parent: Option<String>,
    /// Sensitivity of the credential.
    pub sensitivity: Sensitivity,
    /// A delegation token the requester presented (RFC 8693's subject token). Its current actor is
    /// the holder, and it must cover the credential as well as the gate allowing it. When `None`,
    /// the holder's delegation as the guard recorded it is used, if it has one.
    pub delegation: Option<String>,
}

/// A credential issue in progress: the session stays locked from the gate's answer until the
/// grant is recorded, so it cannot become exposed in between.
pub struct Issuing {
    session: Session,
    issue: Issue,
    holder: String,
    requests: Vec<GateRequest>,
    delegation: Option<DelegationFacts>,
}

impl std::fmt::Debug for Issuing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Issuing")
            .field("issue", &self.issue)
            .field("holder", &self.holder)
            .finish_non_exhaustive()
    }
}

/// Locks the session and asks its gate whether `issue` may proceed: the holder must be allowed
/// to obtain the grant (`request_credential`) and, for a derived grant, the parent's holder must be
/// allowed to mint it for the holder (`mint_credential`). Nothing is recorded yet.
///
/// # Errors
/// Fails if the guard does not know the session or the holder, the parent is not a live grant of
/// the session, or the gate refuses; the message says why.
pub fn begin_issue(env: &Env, issue: &Issue) -> Result<Issuing, String> {
    let mut session = open(env, &issue.session)?;
    let presented = match &issue.delegation {
        Some(token) => Some(
            session
                .kernel
                .verify_delegation(token)
                .map_err(|error| format!("the delegation token does not verify ({error})"))?,
        ),
        None => None,
    };
    let holder = match (&issue.holder, &presented) {
        (Some(holder), Some(facts)) if *holder != facts.actor.0 => {
            return Err(format!(
                "the delegation token's current actor is {}, not {holder}",
                facts.actor.0
            ));
        }
        (Some(holder), _) => holder.clone(),
        (None, Some(facts)) => facts.actor.0.clone(),
        (None, None) => engine::main_agent(&issue.session),
    };
    if !session.state.agents.contains_key(&holder) {
        return Err(format!(
            "{holder} is not an agent of session {}",
            issue.session
        ));
    }
    session.ensure_node(&issue.root, NodeKind::Credential, Some(issue.sensitivity))?;
    session.ensure_node(&issue.grant, NodeKind::Credential, Some(issue.sensitivity))?;
    let grant = NodeId(issue.grant.clone());
    let mut requests = Vec::new();
    if let Some(parent) = &issue.parent {
        let parent_node = NodeId(parent.clone());
        if session.kernel.revoked().contains(&parent_node) {
            return Err(format!("{parent} has been revoked"));
        }
        let minter = session
            .kernel
            .holdings()
            .iter()
            .find(|(_, held)| held.contains(&parent_node))
            .map(|(minter, _)| minter.clone())
            .ok_or_else(|| format!("no agent of session {} holds {parent}", issue.session))?;
        requests.push(GateRequest {
            subject: minter,
            action: GateAction::MintCredential,
            resource: grant.clone(),
            arguments: BTreeMap::new(),
            recipient: Some(NodeId(holder.clone())),
        });
    }
    requests.push(GateRequest {
        subject: NodeId(holder.clone()),
        action: GateAction::RequestCredential,
        resource: grant,
        arguments: BTreeMap::new(),
        recipient: None,
    });
    for request in &requests {
        let evaluation = session
            .kernel
            .evaluate(request)
            .map_err(|error| error.to_string())?;
        if evaluation.verdict != Verdict::Allow {
            let who = &request.subject.0;
            let why = if evaluation
                .reasons
                .iter()
                .any(|reason| reason == "outside-delegation")
            {
                "its delegation does not cover this credential"
            } else {
                "credentials are never issued to an exposed, infected or quarantined agent"
            };
            return Err(format!(
                "the gate refuses to let {who} {} it ({}): {why}",
                if request.action == GateAction::MintCredential {
                    "mint"
                } else {
                    "obtain"
                },
                evaluation.reasons.join(", ")
            ));
        }
    }
    // On whose behalf the holder acts: the token it presented, which must cover the credential
    // itself, or its delegation as the guard recorded it, verified now (§5.5). The gate has
    // already checked the holder's recorded authority.
    let delegation = match presented {
        Some(facts) => {
            if !sanitaire_kernel::delegation::covers(
                &facts.grants,
                "request_credential",
                &issue.grant,
            ) {
                return Err(format!(
                    "the delegation token does not let {holder} obtain {}",
                    issue.root
                ));
            }
            Some(facts)
        }
        None => {
            let held = session
                .state
                .agents
                .get(&holder)
                .and_then(|agent| agent.delegation.clone());
            match held {
                Some(held) => Some(session.kernel.verify_delegation(&held.token).map_err(
                    |error| {
                        format!(
                            "{holder}'s delegation does not verify ({error}), so it may not obtain credentials"
                        )
                    },
                )?),
                None => None,
            }
        }
    };
    Ok(Issuing {
        session,
        issue: issue.clone(),
        holder,
        requests,
        delegation,
    })
}

impl Issuing {
    /// The agent that will hold the credential.
    #[must_use]
    pub fn holder(&self) -> &str {
        &self.holder
    }

    /// The holder's delegation, if the guard handed it one: the principal it acts for and the
    /// chain of actors that led to it.
    #[must_use]
    pub fn delegation(&self) -> Option<&DelegationFacts> {
        self.delegation.as_ref()
    }

    /// Records the minted grant: its `derives` edge and the gate's decisions, which make the
    /// holder hold it. Call it only once the credential exists.
    ///
    /// # Errors
    /// Fails if the log cannot be written, or the gate's decision differs from its answer in
    /// [`begin_issue`]. The caller must then revoke the credential it minted.
    pub fn record(mut self, env: &Env, journal: Value) -> Result<String, String> {
        let from = self
            .issue
            .parent
            .clone()
            .unwrap_or_else(|| self.issue.root.clone());
        self.session.derive(&from, &self.issue.grant)?;
        for request in &self.requests {
            let ruling = self.session.decide(request)?;
            if ruling.verdict != Verdict::Allow {
                return Err(format!(
                    "the gate changed its answer for {}: {}",
                    self.issue.grant,
                    ruling.reasons.join(", ")
                ));
            }
        }
        self.session.commit(env, journal)?;
        Ok(self.holder)
    }
}

/// Requests revocation of credentials and their derivation closures on the broker's behalf, and
/// queues those it issued for it to carry out. Returns every credential newly requested, parents
/// first.
///
/// # Errors
/// Fails if the session cannot be opened, a credential is unknown, or the log cannot be written.
pub fn revoke_credentials(
    env: &Env,
    session: &str,
    credentials: &[String],
    backend: &str,
) -> Result<Vec<String>, String> {
    let mut open = open(env, session)?;
    let before: BTreeSet<NodeId> = open.kernel.revoked().clone();
    open.revoke(credentials, backend)?;
    let requested: Vec<String> = open.kernel.log()[open.persisted()..]
        .iter()
        .filter_map(|entry| match &entry.event.body {
            EventBody::RevocationRequested { credential, .. } if !before.contains(credential) => {
                Some(credential.0.clone())
            }
            _ => None,
        })
        .collect();
    open.commit(
        env,
        json!({ "at_ms": env.now_ms, "event": "revoke", "credentials": requested }),
    )?;
    Ok(requested)
}

/// A probe of a revoked credential, to record in its holder's evidence log (§8.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Probe {
    /// The credential's node.
    pub credential: String,
    /// What was tried, e.g. `GET https://api.github.com/installation/repositories`.
    pub probe: String,
    /// What came back, e.g. `401 Bad credentials`.
    pub observed: String,
    /// Whether that shows the credential no longer works.
    pub verified: bool,
    /// Whether that shows it still works. Neither when the probe could not tell.
    pub live: bool,
    /// When its issuer said it expires, in milliseconds since the Unix epoch, if it does.
    pub expires_ms: Option<u64>,
    /// When its revocation was first asked for, if the log took the request only later.
    pub asked_ms: Option<u64>,
}

/// How long to wait before each record of a probe or a closing, so that the clock moves on for it.
/// A record whose time equals the one before was written while the log's clock stood still, after the
/// machine's was set back, and does not say when it happened.
pub const RECORDS_APART: std::time::Duration = std::time::Duration::from_millis(2);

/// The end of work on a revocation that no probe settled (§8.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Closing {
    /// The credential's node.
    pub credential: String,
    /// Why nothing more can be done.
    pub outcome: Unproven,
    /// When its issuer said it expires, in milliseconds since the Unix epoch, if it does.
    pub expires_ms: Option<u64>,
    /// When its revocation was first asked for, if the log took the request only later.
    pub asked_ms: Option<u64>,
    /// What was and was not established, for a person.
    pub detail: String,
}

/// Records in a session's evidence log that work on revocations ended without proof.
///
/// # Errors
/// Fails if the session cannot be opened, a credential's revocation was never requested, one said
/// to have expired has not, or the log cannot be written.
pub fn close_revocations(env: &Env, session: &str, closings: &[Closing]) -> Result<(), String> {
    if closings.is_empty() {
        return Ok(());
    }
    let mut open = open(env, session)?;
    for closing in closings {
        std::thread::sleep(RECORDS_APART);
        open.kernel
            .close_revocation(
                &NodeId(closing.credential.clone()),
                closing.outcome,
                Times {
                    expires_ms: closing.expires_ms,
                    asked_ms: closing.asked_ms,
                },
                closing.detail.clone(),
            )
            .map_err(|error| error.to_string())?;
    }
    open.commit(
        env,
        json!({ "at_ms": env.now_ms, "event": "revocation-closed", "closings": closings }),
    )
    .map(|_| ())
}

/// Records probes in a session's evidence log.
///
/// # Errors
/// Fails if the session cannot be opened, a credential's revocation was never requested, or the
/// log cannot be written.
pub fn record_probes(env: &Env, session: &str, probes: &[Probe]) -> Result<(), String> {
    if probes.is_empty() {
        return Ok(());
    }
    let mut open = open(env, session)?;
    for probe in probes {
        std::thread::sleep(RECORDS_APART);
        open.kernel
            .record_probe(
                &NodeId(probe.credential.clone()),
                probe.probe.clone(),
                probe.observed.clone(),
                probe.verified,
                probe.live,
                Times {
                    expires_ms: probe.expires_ms,
                    asked_ms: probe.asked_ms,
                },
            )
            .map_err(|error| error.to_string())?;
    }
    open.commit(
        env,
        json!({ "at_ms": env.now_ms, "event": "probe", "probes": probes }),
    )
    .map(|_| ())
}

/// Credentials queued for the broker to revoke in a session, in the order they were requested.
///
/// # Errors
/// Fails if the session's lock times out.
pub fn queued_revocations(env: &Env, session: &str) -> Result<Vec<String>, String> {
    let store = env.store();
    if !store.has_queued_revocations(session) {
        return Ok(Vec::new());
    }
    Ok(store.lock(session)?.queued_revocations())
}

/// Removes credentials the broker has finished with from a session's queue.
///
/// # Errors
/// Fails if the session's lock times out or the queue cannot be rewritten.
pub fn dequeue_revocations(env: &Env, session: &str, done: &[String]) -> Result<(), String> {
    if done.is_empty() || !env.store().has_queued_revocations(session) {
        return Ok(());
    }
    env.store().lock(session)?.dequeue_revocations(done)
}

/// A session's whole evidence log with a checkpoint over it, signed now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedLog {
    /// Every entry, from the first.
    pub entries: Vec<LogEntry>,
    /// A checkpoint over the last entry.
    pub checkpoint: Checkpoint,
    /// The checkpoint public key, in hex.
    pub checkpoint_key: String,
    /// Hash of the policy in force (§10.3).
    pub policy_hash: String,
}

/// Signs a checkpoint over a session's log and returns it with every entry, for a receipt.
///
/// # Errors
/// Fails if the session cannot be opened or its log is empty.
pub fn seal_log(env: &Env, session: &str) -> Result<SealedLog, String> {
    let mut open = open(env, session)?;
    let checkpoint = open
        .kernel
        .checkpoint()
        .map_err(|error| error.to_string())?;
    let info = open.kernel.info().map_err(|error| error.to_string())?;
    let entries = open.read_log()?;
    if entries.last().map(|entry| &entry.entry_hash) != Some(&checkpoint.entry_hash) {
        return Err("the log on disk does not end where the kernel does".to_owned());
    }
    Ok(SealedLog {
        entries,
        checkpoint,
        checkpoint_key: info.checkpoint_key,
        policy_hash: info.policy_hash,
    })
}

/// The guard's checkpoint public key, in hex, and its identifier: every session's checkpoints, and
/// so every receipt, are signed with it. Public; pin it where receipts are checked.
///
/// # Errors
/// Fails if the key seed cannot be read.
pub fn checkpoint_key(env: &Env) -> Result<(String, String), String> {
    let config = sanitaire_schema::KernelConfig {
        kernel: NodeId(engine::KERNEL_ID.to_owned()),
        episode: "checkpoint-key".to_owned(),
        clock: sanitaire_schema::ClockConfig::System,
        key_seed: Some(env.store().key_seed()?),
        policies: String::new(),
        trusted_kernels: Vec::new(),
        trust_domains: std::collections::BTreeMap::new(),
    };
    let info = Kernel::new(config)
        .and_then(|kernel| kernel.info())
        .map_err(|error| error.to_string())?;
    Ok((info.checkpoint_key, info.checkpoint_key_id))
}

/// Why a session may not use credentials it holds: an agent in it is exposed, infected or
/// quarantined. `None` when every agent is clean; an error when the guard has no such session.
///
/// # Errors
/// Fails if the session's bookkeeping cannot be read.
pub fn fenced(env: &Env, session: &str) -> Result<Option<String>, String> {
    let state: State = env
        .store()
        .peek(session)?
        .ok_or_else(|| format!("the guard has no session {session}"))?;
    let fenced: Vec<(&String, Seiqr)> = state
        .agents
        .iter()
        .filter(|(_, agent)| {
            matches!(
                agent.compartment,
                Seiqr::Exposed | Seiqr::Infected | Seiqr::Quarantined
            )
        })
        .map(|(node, agent)| (node, agent.compartment))
        .collect();
    let Some((node, compartment)) = fenced.first() else {
        return Ok(None);
    };
    let who = if *node == &engine::main_agent(session) {
        "the session".to_owned()
    } else {
        "a subagent".to_owned()
    };
    let why = state
        .exposures
        .iter()
        .find(|exposure| &exposure.agent == *node)
        .map(|exposure| format!(" (it read {})", exposure.source))
        .unwrap_or_default();
    let state_word = match compartment {
        Seiqr::Exposed => "has read untrusted content",
        Seiqr::Infected => "tried a blocked action after reading untrusted content",
        _ => "is quarantined",
    };
    Ok(Some(format!("{who} {state_word}{why}")))
}
