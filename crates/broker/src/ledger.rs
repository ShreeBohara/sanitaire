//! Where a holder's kernel lives, as the broker sees it: a Claude Code session the guard keeps,
//! or a gateway's contact graph.
//!
//! The broker asks a ledger's gate whether an agent may obtain a credential, records the grant in
//! it once the credential exists, and carries out the revocations its fence queues, recording
//! every probe in its evidence log. The broker's own state (grants, receipts) is filed under the
//! ledger's [`Ledger::id`].

use std::{
    fs,
    time::{Duration, Instant},
};

use sanitaire_guard::{
    Env,
    ops::{self, Closing, Probe, SealedLog},
    store::{Locked, lock_dir},
};
use sanitaire_schema::{DelegationFacts, LogEntry, Sensitivity};
use serde_json::Value;

/// How long to wait for a session's lock even past a deadline: its own hooks take it for a moment.
const LEAST_WAIT: Duration = Duration::from_millis(50);

/// What a gateway's ledger id starts with; guard session ids are Claude Code session ids.
pub const GATEWAY_PREFIX: &str = "gateway:";

/// The ledger id of the gateway named `name`.
#[must_use]
pub fn gateway_id(name: &str) -> String {
    format!("{GATEWAY_PREFIX}{name}")
}

/// Whether a ledger id names a gateway's ledger, which only the running gateway can open.
#[must_use]
pub fn is_gateway(id: &str) -> bool {
    id.starts_with(GATEWAY_PREFIX)
}

/// The episode that events in the log of ledger `id` carry. Events are signed for, so this ties a
/// receipt to the session it names.
#[must_use]
pub fn episode(id: &str) -> String {
    id.strip_prefix(GATEWAY_PREFIX).map_or_else(
        || format!("claude-code/{id}"),
        |name| format!("gateway/{name}"),
    )
}

/// A credential the broker is about to mint for an agent (§6.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Issue {
    /// The agent that will hold it; the ledger's own default (a session's main agent) when `None`.
    pub holder: Option<String>,
    /// The configured credential it is minted under, e.g. `credential://broker/shop-push`.
    pub root: String,
    /// The new grant's own node, e.g. `credential://broker/shop-push/g-1f2e…`.
    pub grant: String,
    /// The node of the grant it is derived from, if any. Its holder mints it for the new holder.
    pub parent: Option<String>,
    /// Sensitivity of the credential.
    pub sensitivity: Sensitivity,
    /// A delegation token the requester presented (RFC 8693's subject token): its current actor
    /// holds the credential, and it must cover the credential as well as the gate allowing it.
    pub delegation: Option<String>,
}

/// An issue the gate has allowed and nothing has recorded yet.
pub trait Issuing {
    /// The agent that will hold the credential.
    fn holder(&self) -> &str;

    /// The holder's delegation, if it has one: the principal it acts for and its chain of actors.
    fn delegation(&self) -> Option<&DelegationFacts>;

    /// Records the minted grant: its `derives` edge and the gate's decisions, which make the
    /// holder hold it. Call it only once the credential exists. Returns the holder.
    ///
    /// # Errors
    /// Fails if the log cannot be written or the gate no longer allows the issue; the caller must
    /// then revoke the credential it minted.
    fn record(self: Box<Self>, journal: Value) -> Result<String, String>;
}

/// The kernel and evidence log a holder lives in.
pub trait Ledger {
    /// What the broker files grants issued through it under: a guard session's id, or
    /// [`gateway_id`].
    fn id(&self) -> &str;

    /// Asks the gate whether `issue` may proceed: the holder must be allowed to obtain the grant
    /// (`request_credential`) and, for a derived grant, the parent's holder to mint it for the
    /// holder (`mint_credential`). Nothing is recorded yet.
    ///
    /// # Errors
    /// Fails, saying why, if the holder is unknown, the parent is not a live grant here, a
    /// presented delegation does not verify or cover the credential, or the gate refuses.
    fn begin_issue(&self, issue: &Issue) -> Result<Box<dyn Issuing + '_>, String>;

    /// Requests revocation of credentials and their derivation closures, and queues those the
    /// broker issued for it to carry out. Returns every credential newly requested, parents
    /// first.
    ///
    /// # Errors
    /// Fails if a credential is unknown or the log cannot be written.
    fn revoke_credentials(
        &self,
        credentials: &[String],
        backend: &str,
    ) -> Result<Vec<String>, String>;

    /// Credentials queued for the broker to revoke, in the order they were requested.
    ///
    /// # Errors
    /// Fails if the queue cannot be read.
    fn queued_revocations(&self) -> Result<Vec<String>, String>;

    /// Records probes of revoked credentials in the evidence log.
    ///
    /// # Errors
    /// Fails if a credential's revocation was never requested, or the log cannot be written.
    fn record_probes(&self, probes: &[Probe]) -> Result<(), String>;

    /// Records in the evidence log that work on revocations ended without proof.
    ///
    /// # Errors
    /// Fails if a credential's revocation was never requested, one said to have expired has not,
    /// or the log cannot be written.
    fn close_revocations(&self, closings: &[Closing]) -> Result<(), String>;

    /// The evidence log as it stands.
    ///
    /// # Errors
    /// Fails if the ledger is unknown or its log cannot be read.
    fn entries(&self) -> Result<Vec<LogEntry>, String>;

    /// Removes credentials the broker has finished with from the queue.
    ///
    /// # Errors
    /// Fails if the queue cannot be rewritten.
    fn dequeue_revocations(&self, done: &[String]) -> Result<(), String>;

    /// The whole evidence log with a checkpoint over it, signed now, for a receipt.
    ///
    /// # Errors
    /// Fails if the log cannot be read or does not end where the kernel does.
    fn seal_log(&self) -> Result<SealedLog, String>;
}

/// A Claude Code session the guard keeps, as a ledger. Each call locks the session for as long as
/// it needs it. An issue does not keep it locked while the credential is minted, or a slow server
/// would hold up every hook of the session: see [`Issuing::record`].
#[derive(Debug, Clone)]
pub struct GuardSession<'a> {
    env: &'a Env,
    session: String,
    /// Until when to wait for the session's lock, if not for as long as its own hooks do.
    deadline: Option<Instant>,
}

impl<'a> GuardSession<'a> {
    /// The session `session` of the guard whose state `env` names.
    #[must_use]
    pub fn new(env: &'a Env, session: &str) -> Self {
        Self {
            env,
            session: session.to_owned(),
            deadline: None,
        }
    }

    /// Waits for the session's lock only until `deadline`: what another session's hook can spare.
    #[must_use]
    pub fn until(mut self, deadline: Instant) -> Self {
        self.deadline = Some(deadline);
        self
    }

    /// Whether another process holds the session's lock right now.
    #[must_use]
    pub fn busy(&self) -> bool {
        let lock = self.env.store().session_dir(&self.session).join("lock");
        fs::File::open(lock)
            .is_ok_and(|file| matches!(file.try_lock(), Err(fs::TryLockError::WouldBlock)))
    }

    fn lock(&self) -> Result<Locked, String> {
        let store = self.env.store();
        match self.deadline {
            None => store.lock(&self.session),
            Some(deadline) => lock_dir(
                store.session_dir(&self.session),
                deadline
                    .saturating_duration_since(Instant::now())
                    .max(LEAST_WAIT),
            ),
        }
    }

    /// Fails if a deadline is set and the session's lock is not free by then. What follows takes
    /// the lock itself, and nothing holds it for long.
    fn free(&self) -> Result<(), String> {
        self.deadline.map_or(Ok(()), |_| self.lock().map(drop))
    }
}

/// An issue the session's gate has allowed and nothing has recorded yet. Recording asks the gate
/// again, and refuses if the answer has changed (the holder became exposed in between), so the
/// broker revokes what it minted before anyone has it.
struct GuardIssuing<'a> {
    env: &'a Env,
    issue: ops::Issue,
    holder: String,
    delegation: Option<DelegationFacts>,
}

impl Issuing for GuardIssuing<'_> {
    fn holder(&self) -> &str {
        &self.holder
    }

    fn delegation(&self) -> Option<&DelegationFacts> {
        self.delegation.as_ref()
    }

    fn record(self: Box<Self>, journal: Value) -> Result<String, String> {
        // The session stays locked from this answer until the grant is recorded.
        let issuing = ops::begin_issue(self.env, &self.issue)?;
        // On whose behalf it was minted must still hold. Opening a session whose delegation is about
        // to expire renews it, so its times and ids may differ.
        let behalf = |facts: Option<&DelegationFacts>| {
            facts.map(|facts| (facts.principal.clone(), facts.act.clone()))
        };
        if issuing.holder() != self.holder
            || behalf(issuing.delegation()) != behalf(self.delegation.as_ref())
        {
            return Err("the holder's delegation changed while it was minted".to_owned());
        }
        issuing.record(self.env, journal)
    }
}

impl Ledger for GuardSession<'_> {
    fn id(&self) -> &str {
        &self.session
    }

    fn begin_issue(&self, issue: &Issue) -> Result<Box<dyn Issuing + '_>, String> {
        let issue = ops::Issue {
            session: self.session.clone(),
            holder: issue.holder.clone(),
            root: issue.root.clone(),
            grant: issue.grant.clone(),
            parent: issue.parent.clone(),
            sensitivity: issue.sensitivity,
            delegation: issue.delegation.clone(),
        };
        let allowed = ops::begin_issue(self.env, &issue)?;
        Ok(Box::new(GuardIssuing {
            env: self.env,
            holder: allowed.holder().to_owned(),
            delegation: allowed.delegation().cloned(),
            issue,
        }))
    }

    fn revoke_credentials(
        &self,
        credentials: &[String],
        backend: &str,
    ) -> Result<Vec<String>, String> {
        self.free()?;
        ops::revoke_credentials(self.env, &self.session, credentials, backend)
    }

    fn queued_revocations(&self) -> Result<Vec<String>, String> {
        if !self.env.store().has_queued_revocations(&self.session) {
            return Ok(Vec::new());
        }
        Ok(self.lock()?.queued_revocations())
    }

    fn record_probes(&self, probes: &[Probe]) -> Result<(), String> {
        if probes.is_empty() {
            return Ok(());
        }
        self.free()?;
        ops::record_probes(self.env, &self.session, probes)
    }

    fn close_revocations(&self, closings: &[Closing]) -> Result<(), String> {
        if closings.is_empty() {
            return Ok(());
        }
        self.free()?;
        ops::close_revocations(self.env, &self.session, closings)
    }

    fn entries(&self) -> Result<Vec<LogEntry>, String> {
        self.lock()?.read_log()
    }

    fn dequeue_revocations(&self, done: &[String]) -> Result<(), String> {
        if done.is_empty() || !self.env.store().has_queued_revocations(&self.session) {
            return Ok(());
        }
        self.lock()?.dequeue_revocations(done)
    }

    fn seal_log(&self) -> Result<SealedLog, String> {
        self.free()?;
        ops::seal_log(self.env, &self.session)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gateway_ids_are_told_apart_from_session_ids() {
        assert_eq!(gateway_id("default"), "gateway:default");
        assert!(is_gateway(&gateway_id("eu-1")));
        assert!(!is_gateway("9e3b7c1d-2a4f-4b6e-8c0d-1f3a5b7c9d2e"));
    }
}
