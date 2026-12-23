//! Where a holder's kernel lives, as the broker sees it: a Claude Code session the guard keeps,
//! or a gateway's contact graph.
//!
//! The broker asks a ledger's gate whether an agent may obtain a credential, records the grant in
//! it once the credential exists, and carries out the revocations its fence queues, recording
//! every probe in its evidence log. The broker's own state (grants, receipts) is filed under the
//! ledger's [`Ledger::id`].

use sanitaire_guard::{
    Env,
    ops::{self, Closing, Probe, SealedLog},
};
use sanitaire_schema::{DelegationFacts, LogEntry, Sensitivity};
use serde_json::Value;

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
/// it needs it; an issue keeps it locked from the gate's answer until the grant is recorded, so
/// the holder cannot become exposed in between.
#[derive(Debug, Clone)]
pub struct GuardSession<'a> {
    env: &'a Env,
    session: String,
}

impl<'a> GuardSession<'a> {
    /// The session `session` of the guard whose state `env` names.
    #[must_use]
    pub fn new(env: &'a Env, session: &str) -> Self {
        Self {
            env,
            session: session.to_owned(),
        }
    }
}

struct GuardIssuing<'a> {
    env: &'a Env,
    issuing: ops::Issuing,
}

impl Issuing for GuardIssuing<'_> {
    fn holder(&self) -> &str {
        self.issuing.holder()
    }

    fn delegation(&self) -> Option<&DelegationFacts> {
        self.issuing.delegation()
    }

    fn record(self: Box<Self>, journal: Value) -> Result<String, String> {
        let this = *self;
        this.issuing.record(this.env, journal)
    }
}

impl Ledger for GuardSession<'_> {
    fn id(&self) -> &str {
        &self.session
    }

    fn begin_issue(&self, issue: &Issue) -> Result<Box<dyn Issuing + '_>, String> {
        let issuing = ops::begin_issue(
            self.env,
            &ops::Issue {
                session: self.session.clone(),
                holder: issue.holder.clone(),
                root: issue.root.clone(),
                grant: issue.grant.clone(),
                parent: issue.parent.clone(),
                sensitivity: issue.sensitivity,
                delegation: issue.delegation.clone(),
            },
        )?;
        Ok(Box::new(GuardIssuing {
            env: self.env,
            issuing,
        }))
    }

    fn revoke_credentials(
        &self,
        credentials: &[String],
        backend: &str,
    ) -> Result<Vec<String>, String> {
        ops::revoke_credentials(self.env, &self.session, credentials, backend)
    }

    fn queued_revocations(&self) -> Result<Vec<String>, String> {
        ops::queued_revocations(self.env, &self.session)
    }

    fn record_probes(&self, probes: &[Probe]) -> Result<(), String> {
        ops::record_probes(self.env, &self.session, probes)
    }

    fn close_revocations(&self, closings: &[Closing]) -> Result<(), String> {
        ops::close_revocations(self.env, &self.session, closings)
    }

    fn entries(&self) -> Result<Vec<LogEntry>, String> {
        ops::log(self.env, &self.session)
    }

    fn dequeue_revocations(&self, done: &[String]) -> Result<(), String> {
        ops::dequeue_revocations(self.env, &self.session, done)
    }

    fn seal_log(&self) -> Result<SealedLog, String> {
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
