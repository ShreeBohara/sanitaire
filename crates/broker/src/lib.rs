//! `sanitaire broker`: credentials issued below the model, and revocations proven by probes.
//!
//! The broker mints short-lived, narrowly scoped credentials from backends that can revoke them
//! (OpenBao tokens, GitHub App installation tokens), and only to an agent its session's gate
//! allows: issuing is a `request_credential` decision in the holder's kernel, so an exposed,
//! infected or quarantined agent gets nothing. Each credential is its own node in the holder's
//! contact graph, `derives`-linked from the configured credential (or the grant) it was minted
//! from.
//!
//! When the fence requests the revocation of a holder's credentials, the guard queues those the
//! broker issued; the broker revokes them parents first with its own authority, then probes each
//! until a probe sees it dead. Only then is the revocation recorded as verified, in the holder's
//! evidence log. One that can only expire, or cannot be revoked, is closed without proof and says
//! so. Once nothing in an incident is open, a receipt that verifies offline is written. See
//! ADR-0015, ADR-0024 and `docs/authority.md`.

pub mod backend;
pub mod config;
pub mod exchange;
pub mod http;
pub mod jwt;
pub mod ledger;
pub mod receipt;
pub mod seal;
pub mod store;

use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
    time::{Duration, Instant},
};

use sanitaire_guard::{
    Env, Revoker,
    engine::{BROKER_CREDENTIALS, now_ms},
    ops,
    session::State,
};
use sanitaire_scan::text::escape;
use sanitaire_schema::{EventBody, LogEntry, NodeId, Sensitivity, Unproven, Verdict};
use serde_json::json;
use zeroize::Zeroizing;

use crate::{
    backend::{Backend, Held, OnBehalf, Probe, Scope, Sight},
    config::{Config, CredentialConfig},
    ledger::{GuardSession, Issue, Ledger},
    seal::Sealer,
    store::{Grant, Lock, ProbeRecord, Revocation, Store, new_grant_id},
};

pub use crate::config::FILE as CONFIG_FILE;

/// Probes kept per grant, newest last.
const PROBES_KEPT: usize = 8;

/// Probes after which a credential still seen live is reported as a zombie.
const ZOMBIE_ATTEMPTS: u32 = 12;

/// How long after its expiry the broker keeps the secret of a credential no probe has seen dead,
/// so a later probe can still settle it.
const EXPIRED_GRACE_MS: u64 = 24 * 3_600_000;

/// What a hook may spend on the revocations other sessions left open.
const OTHERS_BUDGET: Duration = Duration::from_secs(1);

/// How long issuing works on the revocation of a credential it minted and may not hand out. If that
/// is not enough, it stays open like any other.
const REFUSED_BUDGET: Duration = Duration::from_secs(4);

/// The least time worth starting a request with.
const LEAST_TIME: Duration = Duration::from_millis(50);

/// The backend named by a request to revoke a credential that a fresh one replaced. That is
/// housekeeping, not an incident.
const REPLACED: &str = "sanitaire-broker (replaced)";

/// What the log calls a revocation an operator asked for.
const OPERATOR: &str = "sanitaire-broker";

/// Two requests closer than this were made at the same time: a receipt shows tenths of a second.
const SAME_TIME_MS: u64 = 100;

/// What the log calls one that whoever was issued the credential asked for, as the launcher does for
/// a fenced session's server.
const WITHDRAWN: &str = "sanitaire-broker (withdrawn)";

/// Who the broker's record says asked for one that a fence asked for, or could not, and the log does
/// not show it.
const FENCED: &str = "sanitaire-broker (fenced)";

/// What a user can do about a grant's file that cannot be read.
pub const UNREADABLE_HELP: &str = "Such a file may belong to any session, and its credential may still work. Restore the file if you can. If not, revoke its credential at the issuer, or wait until it has expired, and then delete the file";

/// The file in a session's directory saying that its hooks looked for requests other sessions lost,
/// and which unreadable files they have named.
const LOOKED: &str = "broker-looked";

/// How much later than its parent a derived credential may expire: clock skew and rounding.
const DERIVED_SLACK_MS: u64 = 60_000;

/// GitHub installation tokens always last this long.
const GITHUB_TOKEN_MS: u64 = 3_600_000;

/// A request to issue a credential.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssueRequest {
    /// The configured credential's name.
    pub credential: String,
    /// The holder's Claude Code session.
    pub session: String,
    /// The holder's agent node; the session's main agent when `None`.
    pub holder: Option<String>,
    /// The grant to derive it from, if any. Its holder mints it for the new holder.
    pub parent: Option<String>,
    /// A delegation token the requester presented (RFC 8693's subject token): its current actor
    /// holds the credential, and it must cover the credential as well as the gate allowing it.
    pub delegation: Option<String>,
}

/// A request to issue a credential in a given ledger ([`Broker::issue_in`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialRequest {
    /// The configured credential's name.
    pub credential: String,
    /// The holder's agent node; the ledger's default agent when `None`.
    pub holder: Option<String>,
    /// The grant to derive it from, if any. Its holder mints it for the new holder.
    pub parent: Option<String>,
    /// A delegation token the requester presented (RFC 8693's subject token).
    pub delegation: Option<String>,
}

/// An issued credential.
pub struct Issued {
    /// The grant, as stored.
    pub grant: Grant,
    /// The secret, for the tool runtime.
    pub secret: Zeroizing<String>,
}

impl std::fmt::Debug for Issued {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Issued")
            .field("grant", &self.grant)
            .field("secret", &"<redacted>")
            .finish()
    }
}

/// What a revocation run did for a session.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CascadeReport {
    /// The session.
    pub session: String,
    /// Credentials a probe newly saw dead, with their zombie windows in milliseconds, if the clock
    /// allowed measuring them.
    pub verified: Vec<(String, Option<u64>)>,
    /// Those of `verified` first seen dead only after they had expired: nothing shows that the
    /// revocation itself worked.
    pub late: Vec<String>,
    /// Credentials still to be revoked or verified, and why.
    pub pending: Vec<(String, String)>,
    /// Those of `pending` a probe last saw still working.
    pub working: Vec<String>,
    /// Those of `working` after many probes.
    pub zombies: Vec<String>,
    /// Those of `working` a probe saw working after they should have expired.
    pub overdue: Vec<String>,
    /// Credentials that expired before any probe saw them dead, newly closed without proof.
    pub expired: Vec<String>,
    /// Credentials that cannot be revoked, newly closed without proof: the user must rotate them.
    pub rotate: Vec<String>,
    /// Whether the ledger's log could be read, so that nothing it requests was overlooked.
    pub log_read: bool,
    /// Files of grants that could not be read. They are among the errors too.
    pub unreadable: Vec<String>,
    /// The broker's own notes about the session that could not be read, and were written again. They
    /// are among the errors too.
    pub damaged: Vec<String>,
    /// What went wrong along the way.
    pub errors: Vec<String>,
    /// The receipts written, one for each incident with nothing left open.
    pub receipts: Vec<PathBuf>,
}

/// Who retries, and when nobody does.
const RETRIES: &str = "later calls of any session on this machine retry for a moment, and `sanitaire broker verify` waits longer for a slow server; if neither gets through, they work until they expire";

/// `1 credential`, `2 credentials`.
fn credentials(count: usize) -> String {
    format!("{count} credential{}", if count == 1 { "" } else { "s" })
}

impl CascadeReport {
    /// Whether the run had nothing to do.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.verified.is_empty()
            && self.pending.is_empty()
            && self.expired.is_empty()
            && self.rotate.is_empty()
            && self.errors.is_empty()
            && self.receipts.is_empty()
    }

    /// What to tell a person, one clause per kind of outcome: `whose` credentials they were, and
    /// what happens to those still open.
    #[must_use]
    pub fn clauses(&self, whose: &str, next: &str) -> Vec<String> {
        let mut parts = Vec::new();
        if !self.verified.is_empty() {
            // One unmeasured window could be the slowest.
            let windows: Option<Vec<u64>> = self.verified.iter().map(|(_, ms)| *ms).collect();
            let slowest = windows.map_or_else(
                || format!("how long after the request {}", receipt::UNMEASURED),
                |windows| {
                    format!(
                        "slowest within {:.1} s of the request",
                        windows.into_iter().max().unwrap_or(0) as f64 / 1000.0
                    )
                },
            );
            parts.push(format!(
                "revoked {} {whose}, and a probe showed each one dead ({slowest})",
                credentials(self.verified.len())
            ));
        }
        if !self.late.is_empty() {
            parts.push(format!(
                "first seen dead only after expiring, so nothing shows the revocation itself worked: {}",
                self.late.join(", ")
            ));
        }
        if !self.working.is_empty() {
            parts.push(format!(
                "STILL WORKING when last probed: {}; {next}",
                self.working.join(", ")
            ));
        }
        if !self.overdue.is_empty() {
            parts.push(format!(
                "working after the expiry their issuer set, so expiry will not stop them: {}",
                self.overdue.join(", ")
            ));
        }
        if !self.zombies.is_empty() {
            parts.push(format!(
                "still working after many probes, rotate what minted them: {}",
                self.zombies.join(", ")
            ));
        }
        let unsettled: Vec<String> = self
            .pending
            .iter()
            .filter(|(node, _)| !self.working.contains(node))
            .map(|(node, why)| format!("{node} ({why})"))
            .collect();
        if !unsettled.is_empty() {
            parts.push(format!(
                "not verified yet: {}; {next}",
                unsettled.join(", ")
            ));
        }
        if !self.expired.is_empty() {
            parts.push(format!(
                "expired before any probe saw them dead, so not proven: {}",
                self.expired.join(", ")
            ));
        }
        if !self.rotate.is_empty() {
            parts.push(format!(
                "cannot be revoked, rotate them yourself: {}",
                self.rotate.join(", ")
            ));
        }
        if !self.errors.is_empty() {
            parts.push(format!("errors: {}", self.errors.join("; ")));
        }
        for receipt in &self.receipts {
            parts.push(format!("receipt: {}", receipt.display()));
        }
        if !self.receipts.is_empty() {
            parts.push(receipt::SHARING.to_owned());
        }
        parts
    }

    /// A one-paragraph notice for the user, or `None` when there is nothing to say.
    #[must_use]
    pub fn notice(&self) -> Option<String> {
        if self.is_empty() {
            return None;
        }
        let parts = self.clauses("this session held", RETRIES);
        Some(format!("sanitaire broker: {}.", parts.join("; ")))
    }

    /// What to tell the user of another session: how it came out, or that a credential still
    /// works. That a retry got nowhere is not worth their time; the grant records it.
    #[must_use]
    fn notice_elsewhere(&self) -> Option<String> {
        if self.verified.is_empty()
            && self.expired.is_empty()
            && self.rotate.is_empty()
            && self.working.is_empty()
        {
            return None;
        }
        let parts = self.clauses("another session held", RETRIES);
        Some(format!(
            "sanitaire broker, finishing the work of session {}: {}.",
            self.session,
            parts.join("; ")
        ))
    }
}

/// The broker.
#[derive(Debug)]
pub struct Broker {
    env: Env,
    config: Config,
    store: Store,
}

impl Broker {
    /// Opens the broker configured in the state directory, or `None` without a `broker.toml`.
    ///
    /// # Errors
    /// Fails if the configuration does not parse or validate.
    pub fn open(env: &Env) -> Result<Option<Self>, String> {
        Ok(Config::load(&env.state, env.home.as_deref())?
            .map(|config| Self::with_config(env, config)))
    }

    /// A broker with an explicit configuration.
    #[must_use]
    pub fn with_config(env: &Env, config: Config) -> Self {
        Self {
            env: env.clone(),
            store: Store::new(&env.state),
            config,
        }
    }

    /// The configuration.
    #[must_use]
    pub fn config(&self) -> &Config {
        &self.config
    }

    /// The store.
    #[must_use]
    pub fn store(&self) -> &Store {
        &self.store
    }

    /// Checks each backend: that the broker's own token or key works.
    #[must_use]
    pub fn check_backends(&self) -> Vec<(String, Result<String, String>)> {
        self.config
            .backends
            .keys()
            .map(|name| {
                let result = self.backend(name).and_then(|backend| backend.check());
                (name.clone(), result)
            })
            .collect()
    }

    /// Carries out the revocations of every session that has any queued, pending or requested in
    /// its log, whether or not a retry is due. Also erases the old secrets of credentials whose
    /// revocation nobody asked for.
    #[must_use]
    pub fn cascade_all(&self, budget: Duration) -> Vec<CascadeReport> {
        let guard = self.env.store();
        let (holding, unreadable) = self.store.holding();
        for session in &holding {
            ask_for_lost(&self.env, &self.store, session);
        }
        let (pending, mut errors) = self.store.pending();
        errors.extend(unreadable);
        let mut sessions: Vec<String> = pending.into_iter().map(|(session, _)| session).collect();
        sessions.extend(
            session_dirs(&guard)
                .into_iter()
                .filter(|session| guard.has_queued_revocations(session)),
        );
        // The run of one with damaged notes writes them again, and names them.
        sessions.extend(holding.into_iter().filter(|session| {
            self.store.log_asks(&guard, session) || !self.store.damaged(session).is_empty()
        }));
        // Of these, the log may know nothing.
        let grants = self.store.read_grants().0;
        sessions.extend(
            grants
                .iter()
                // Nothing is queued any more if only the last save of a record failed.
                .filter(|grant| {
                    open_off_the_log(grant) || grant.revocation.is_some() && !self.finished(grant)
                })
                .map(|grant| grant.session.clone()),
        );
        // Found again even if the broker looked at the log before and has lost its record since.
        // `still_open` says what cannot be read.
        // A log that is back after it was lost does not say yet what became of what it requested.
        let ended: Vec<Grant> = grants
            .into_iter()
            .filter(|grant| self.ended(&grant.session))
            .collect();
        let (open, _) = self.open_in_logs(&ended);
        sessions.extend(open.into_iter().map(|(session, _)| session));
        // A gateway's ledger is locked by the running gateway, which carries out its own.
        let mut seen = BTreeSet::new();
        sessions.retain(|session| !ledger::is_gateway(session) && seen.insert(session.clone()));
        let mut reports: Vec<CascadeReport> = sessions
            .iter()
            .map(|session| self.cascade(session, budget))
            .collect();
        let mut erasing = CascadeReport {
            session: "(any): erasing old secrets".to_owned(),
            errors,
            ..CascadeReport::default()
        };
        // Of no session, so whatever any session still has queued is left alone.
        match self.store.lock() {
            Ok(lock) => self.erase_expired_secrets(&lock, "", &mut erasing),
            Err(error) => erasing.errors.push(error),
        }
        reports.push(erasing);
        reports.retain(|report| !report.is_empty());
        reports
    }

    fn backend(&self, name: &str) -> Result<Box<dyn Backend>, String> {
        let config = self
            .config
            .backends
            .get(name)
            .ok_or_else(|| format!("no backend named {name}"))?;
        backend::build(config).map_err(|error| format!("backend {name}: {error}"))
    }

    fn sealer(&self) -> Result<Sealer, String> {
        Sealer::from_seed(&self.env.store().key_seed()?)
    }

    fn credential(&self, name: &str) -> Result<&CredentialConfig, String> {
        self.config
            .credentials
            .get(name)
            .ok_or_else(|| format!("no credential named {name} in {CONFIG_FILE}"))
    }

    /// Issues a credential to an agent of a session, if its gate allows. The secret is returned
    /// for the tool runtime and kept only (sealed) if the backend needs it to revoke or probe.
    ///
    /// # Errors
    /// Fails if the gate refuses, the backend refuses or would grant more than asked, the
    /// credential's probe cannot see it live (so it could never prove it revoked), or the grant
    /// cannot be recorded. In the last two cases the credential is revoked again at once. If recording
    /// was refused or failed, that revocation stays open until a probe shows the credential dead.
    pub fn issue(&self, request: &IssueRequest) -> Result<Issued, String> {
        self.issue_in(
            &GuardSession::new(&self.env, &request.session),
            &CredentialRequest {
                credential: request.credential.clone(),
                holder: request.holder.clone(),
                parent: request.parent.clone(),
                delegation: request.delegation.clone(),
            },
        )
    }

    /// Issues a credential to an agent of `ledger`, if its gate allows: [`Broker::issue`] for
    /// any ledger, such as a gateway's.
    ///
    /// # Errors
    /// As [`Broker::issue`].
    pub fn issue_in(
        &self,
        ledger: &dyn Ledger,
        request: &CredentialRequest,
    ) -> Result<Issued, String> {
        let config = self.credential(&request.credential)?;
        let backend = self.backend(&config.backend)?;
        let now = now_ms();
        let parent = match &request.parent {
            Some(id) => {
                let parent = self
                    .store
                    .grant(id)?
                    .ok_or_else(|| format!("no grant {id}"))?;
                if parent.session != ledger.id() {
                    return Err(format!(
                        "{id} belongs to another session; derived credentials stay in their parent's session"
                    ));
                }
                if parent.backend != config.backend {
                    return Err(format!(
                        "{id} was minted by backend {}, not {}",
                        parent.backend, config.backend
                    ));
                }
                if parent.revocation.is_some() {
                    return Err(format!("{id} has been revoked"));
                }
                if parent.expires_ms <= now {
                    return Err(format!("{id} has expired"));
                }
                Some(parent)
            }
            None => None,
        };
        let default_ttl = match backend.kind() {
            "openbao" => 900,
            "github-app" => 3600,
            _ => 0,
        };
        let mut ttl_secs = config
            .ttl
            .as_deref()
            .map(config::parse_duration)
            .transpose()
            .map_err(|why| format!("ttl {why}"))?
            .unwrap_or(default_ttl);
        if let Some(parent) = &parent {
            let left_ms = parent.expires_ms.saturating_sub(now);
            ttl_secs = ttl_secs.min(left_ms / 1000);
            if ttl_secs < 60 {
                return Err(format!("{} expires in under a minute", parent.id));
            }
            // A child may not outlive its parent, and a GitHub token's hour cannot be shortened.
            if backend.kind() == "github-app" && left_ms + DERIVED_SLACK_MS < GITHUB_TOKEN_MS {
                return Err(format!(
                    "{} has {} min left, and a GitHub token derived from it would last an hour, outliving it: derive within a minute of minting the parent, or issue a fresh credential",
                    parent.id,
                    left_ms / 60_000
                ));
            }
        }
        let id = new_grant_id()?;
        let root = format!("{BROKER_CREDENTIALS}{}", request.credential);
        let node = format!("{root}/{id}");
        // The ledger records nothing until the credential exists, and checks again then.
        let issuing = ledger.begin_issue(&Issue {
            holder: request.holder.clone(),
            root,
            grant: node.clone(),
            parent: parent.as_ref().map(|parent| parent.node.clone()),
            sensitivity: config.sensitivity,
            delegation: request.delegation.clone(),
        })?;
        let holder = issuing.holder().to_owned();
        let (principal, act) = issuing.delegation().map_or((None, None), |delegation| {
            (
                Some(delegation.principal.0.clone()),
                Some(delegation.act.clone()),
            )
        });
        let minted = backend.mint(
            &Scope {
                grant: &id,
                credential: config,
                ttl_secs,
                parent: parent.as_ref().map(|parent| &parent.handle),
                on_behalf: principal
                    .as_deref()
                    .zip(act.as_ref())
                    .map(|(principal, act)| OnBehalf { principal, act }),
            },
            now,
        )?;
        let held = Held {
            handle: &minted.handle,
            secret: Some(minted.secret.as_str()),
            deadline: None,
        };
        let undone = |why: String| {
            let undone = match backend.revoke(held) {
                Ok(_) => "it was revoked again".to_owned(),
                Err(error) => format!("revoking it again failed too ({error}): revoke it by hand"),
            };
            format!("{why}; {undone}")
        };
        let undo = |why: String| Err(undone(why));
        if let Some(parent) = &parent
            && minted.expires_ms > parent.expires_ms.saturating_add(DERIVED_SLACK_MS)
        {
            return undo(format!(
                "the backend gave the derived credential a life beyond its parent {}",
                parent.id
            ));
        }
        let baseline = if backend.revocable() {
            let probe = backend.probe(held);
            if probe.sight != Sight::Live {
                return undo(format!(
                    "the new credential's probe ({} → {}) does not see it live, so it could never show it revoked",
                    probe.probe, probe.observed
                ));
            }
            if let Err(error) = backend.control(None) {
                return undo(format!(
                    "no probe could ever count as proof that the new credential is revoked: {error}"
                ));
            }
            Some(record(&probe, now_ms()))
        } else {
            None
        };
        let sealed = if backend.needs_secret() {
            match self
                .sealer()
                .and_then(|sealer| sealer.seal(&id, &minted.secret))
            {
                Ok(sealed) => Some(sealed),
                Err(error) => {
                    return undo(format!("could not keep the credential sealed ({error})"));
                }
            }
        } else {
            None
        };
        let mut grant = Grant {
            id: id.clone(),
            credential: request.credential.clone(),
            backend: config.backend.clone(),
            kind: backend.kind().to_owned(),
            issuer: backend.issuer(),
            node,
            parent: parent.map(|parent| parent.id),
            session: ledger.id().to_owned(),
            holder,
            issued_ms: now,
            expires_ms: minted.expires_ms,
            handle: minted.handle.clone(),
            sealed,
            revocable: backend.revocable(),
            baseline,
            revocation: None,
            failed: None,
            principal,
            act,
        };
        // Held until this returns: by then the log shows the issue, or the grant its refusal.
        let listed = self.store.begin_issuing(ledger.id(), &id);
        let _being_issued = match listed.and_then(|held| self.store.save(&grant).map(|()| held)) {
            Ok(held) => held,
            Err(error) => return undo(format!("could not save the grant ({error})")),
        };
        let journal = json!({
            "at_ms": now,
            "event": "broker-issue",
            "grant": grant.id,
            "credential": grant.credential,
            "holder": grant.holder,
        });
        let recorded = if ledger::is_gateway(ledger.id()) {
            // A gateway checks its whole log whenever it starts.
            Ok(())
        } else {
            self.store.hold(&self.env.store(), ledger.id())
        }
        .and_then(|()| issuing.record(journal));
        if let Err(error) = recorded {
            let why = format!("could not record the grant in the session's log ({error})");
            grant.failed = Some(why.clone());
            if !grant.revocable {
                // Nothing was made for it, and nobody received it.
                return Err(match self.store.save(&grant) {
                    Ok(()) => why,
                    Err(error) => {
                        self.forget_unlogged(ledger, &grant);
                        format!("{why}; and its record could not be updated ({error})")
                    }
                });
            }
            grant.revocation = Some(Revocation {
                requested_ms: now_ms(),
                ..Revocation::default()
            });
            // On record before the first try, like any other request.
            if let Err(error) = self
                .store
                .save(&grant)
                .and_then(|()| self.store.set_pending(ledger.id(), Some(0)))
            {
                let undone = undone(format!(
                    "{why}; and its record could not be updated ({error})"
                ));
                if backend::confirmed_probe(backend.as_ref(), held).sight == Sight::Dead {
                    self.forget_unlogged(ledger, &grant);
                }
                return Err(undone);
            }
            let deadline = Instant::now() + REFUSED_BUDGET;
            if let Ok(lock) = self.store.lock_within(REFUSED_BUDGET) {
                let left = deadline.saturating_duration_since(Instant::now());
                let _ = self.cascade_locked(&lock, ledger, left, false);
            } else {
                // Another broker process is at work. Nothing is recorded, so a later run does it
                // again and probes.
                let _ = backend.revoke(held);
            }
            return Err(format!("{why}; {}", self.what_became_of(&id)));
        }
        Ok(Issued {
            grant,
            secret: minted.secret,
        })
    }

    /// Removes the record of a credential that nobody received and that works no more, if it cannot be
    /// brought up to date: a full disk still lets files go. If the log names the credential, even
    /// from an issue cut off halfway, a fence may ask for it, so the record stays.
    fn forget_unlogged(&self, ledger: &dyn Ledger, grant: &Grant) {
        let named = |entry: &LogEntry| {
            matches!(&entry.event.body, EventBody::NodeRegistered { node, .. }
                if node.0 == grant.node)
        };
        if ledger.entries().is_ok_and(|log| !log.iter().any(named)) {
            self.store.forget(&grant.id);
        }
    }

    /// What is known of a credential that was minted and not handed out.
    fn what_became_of(&self, id: &str) -> String {
        let revocation = match self.store.grant(id) {
            Ok(grant) => grant.and_then(|grant| grant.revocation),
            Err(_) => None,
        };
        match revocation {
            Some(revocation) if revocation.verified_ms.is_some() => {
                "it was revoked again, and a probe showed it dead".to_owned()
            }
            Some(Revocation {
                error: Some(error), ..
            }) => format!(
                "it is not proven revoked yet ({error}), so it may still work, though nobody received it: the broker tries again"
            ),
            _ => "it is not proven revoked yet, so it may still work, though nobody received it: the broker tries again"
                .to_owned(),
        }
    }

    /// What the evidence log says became of every revocation requested in a session, in request
    /// order: what is recorded, whoever did the work. If what the guard kept beside the log is gone,
    /// the broker's records know more ([`Broker::ended`]).
    ///
    /// # Errors
    /// Fails if there is no such session or its log cannot be read.
    pub fn standing(&self, session: &str) -> Result<Vec<receipt::Revoked>, String> {
        if ledger::is_gateway(session) {
            return Err(gateway_owned(session));
        }
        if self
            .env
            .store()
            .peek::<serde_json::Value>(session)?
            .is_none()
            && self.store.session_grants(session).0.is_empty()
        {
            return Err(format!("the guard has no session {session}"));
        }
        Ok(receipt::revocations(
            &GuardSession::new(&self.env, session).entries()?,
        ))
    }

    /// Whether what the guard kept about a session is gone, so that nothing can be added to its log.
    /// One that cannot be read is not gone.
    #[must_use]
    pub fn ended(&self, session: &str) -> bool {
        !ledger::is_gateway(session)
            && matches!(
                self.env.store().peek::<serde_json::Value>(session),
                Ok(None)
            )
    }

    /// Whether nothing is left to do about a grant's revocation: it is closed, and the log says so or
    /// can say nothing more.
    fn finished(&self, grant: &Grant) -> bool {
        grant.revocation.as_ref().is_some_and(|revocation| {
            settled(revocation) || (revocation.closed() && self.ended(&grant.session))
        })
    }

    /// Revocations of credentials the broker issued that some session's log shows as open, each
    /// with its session, unless one of `grants` says what became of it; and what could not be read.
    /// Only logs that request a revocation are parsed. A gateway's is not read.
    fn open_in_logs(&self, grants: &[Grant]) -> (Vec<(String, String)>, Vec<String>) {
        let guard = self.env.store();
        let mut open = Vec::new();
        let mut errors = Vec::new();
        for session in session_dirs(&guard) {
            let requested = match self.store.log_requests(&guard, &session) {
                Ok(false) => continue,
                Ok(true) => GuardSession::new(&self.env, &session).entries(),
                Err(error) => Err(error),
            };
            match requested {
                Ok(entries) => open.extend(
                    receipt::revocations(&entries)
                        .into_iter()
                        .filter(|revoked| revoked.outcome == receipt::Outcome::Open)
                        .filter(|revoked| {
                            !grants.iter().any(|grant| {
                                grant.node == revoked.credential && self.finished(grant)
                            })
                        })
                        .map(|revoked| (session.clone(), revoked.credential)),
                ),
                Err(error) => errors.push(format!("the log of session {session}: {error}")),
            }
        }
        (open, errors)
    }

    /// Revocations still open in any session, by the broker's records, the queues or the logs, each
    /// with its session; and what could not be read. Revokes and probes nothing.
    #[must_use]
    pub fn still_open(&self) -> (Vec<(String, String)>, Vec<String>) {
        let (grants, mut errors) = self.store.read_grants();
        let mut open: Vec<(String, String)> = grants
            .iter()
            .filter(|grant| grant.revocation.is_some() && !self.finished(grant))
            .map(|grant| (grant.session.clone(), grant.node.clone()))
            .collect();
        for session in session_dirs(&self.env.store()) {
            match GuardSession::new(&self.env, &session).queued_revocations() {
                Ok(queued) => {
                    for node in queued {
                        let item = (session.clone(), node);
                        if !open.contains(&item) {
                            open.push(item);
                        }
                    }
                }
                Err(error) => errors.push(format!("session {session}: {error}")),
            }
        }
        let (in_logs, unreadable) = self.open_in_logs(&grants);
        for item in in_logs {
            if !open.contains(&item) {
                open.push(item);
            }
        }
        errors.extend(unreadable);
        (open, errors)
    }

    /// Credentials that may still work although no request to revoke them is on record, of one
    /// session or of all, each with whether a request may have been lost: what the guard kept about
    /// the session is gone or cannot be read, or its log does not show all that it has to.
    #[must_use]
    pub fn unasked(&self, session: Option<&str>) -> Vec<(Grant, bool)> {
        let mut grants = self.store.read_grants().0;
        grants.retain(|grant| {
            session.is_none_or(|session| grant.session == session) && unasked_and_live(grant)
        });
        // Looked at before the logs: whoever is done by then has written to them.
        let being_issued: BTreeSet<String> = grants
            .iter()
            .filter(|grant| self.store.is_being_issued(&grant.id))
            .map(|grant| grant.id.clone())
            .collect();
        let mut records: BTreeMap<String, Records> = BTreeMap::new();
        for grant in &grants {
            if !ledger::is_gateway(&grant.session) && !records.contains_key(&grant.session) {
                let kept = Records::of(&self.env, &grant.session).or_else(|_| {
                    // Another process may just be writing to it.
                    std::thread::sleep(Duration::from_millis(50));
                    Records::of(&self.env, &grant.session)
                });
                // A log that cannot be read shows nothing.
                records.insert(grant.session.clone(), kept.unwrap_or_default());
            }
        }
        grants
            .into_iter()
            .filter_map(|grant| {
                let Some(kept) = records.get(&grant.session) else {
                    return Some((grant, false));
                };
                let lost = !being_issued.contains(&grant.id)
                    && (kept.state.is_none() || kept.lost_request(&grant));
                // Its issue may have been refused since the grants were read.
                let gone = || {
                    let now = self.store.grant(&grant.id);
                    matches!(now, Ok(Some(now)) if !unasked_and_live(&now))
                };
                // If its revocation is requested, the log says what became of it.
                (!kept.requests(&grant.node) && !(lost && gone())).then_some((grant, lost))
            })
            .collect()
    }

    /// Requests revocation of grants (and what was derived from them) through their sessions'
    /// kernels, then runs the revocation for each session. If a session's log cannot take the request,
    /// the broker's own record has it, and it is carried out all the same. That is among the reports'
    /// errors, unless what the guard kept about the session is gone. So is a grant that is unknown;
    /// the others are revoked all the same.
    ///
    /// # Errors
    /// Fails if none of the grants can be looked up.
    pub fn revoke(&self, ids: &[String], budget: Duration) -> Result<Vec<CascadeReport>, String> {
        self.revoke_as(ids, OPERATOR, budget)
    }

    /// [`Broker::revoke`] by whoever was issued the credentials. Unlike an operator's request, it does
    /// not keep the session from getting fresh ones.
    ///
    /// # Errors
    /// As [`Broker::revoke`].
    pub fn withdraw(&self, ids: &[String], budget: Duration) -> Result<Vec<CascadeReport>, String> {
        self.revoke_as(ids, WITHDRAWN, budget)
    }

    /// Whether it was an operator who first asked to revoke one of `ids`, by the log of `session`, or
    /// by their records if the log could not take the request. Of one that it took, the records say
    /// it only later: whoever asks may have to wait for the broker's lock.
    ///
    /// # Errors
    /// Fails if the log cannot be read.
    pub fn operator_revoked(&self, session: &str, ids: &[String]) -> Result<bool, String> {
        let off_the_log = |id: &String| {
            matches!(self.store.grant(id), Ok(Some(Grant { revocation: Some(revocation), .. }))
                if revocation.asked_by.as_deref() == Some(OPERATOR))
        };
        if ids.iter().any(off_the_log) {
            return Ok(true);
        }
        let entries = GuardSession::new(&self.env, session).entries()?;
        Ok(entries.iter().any(|entry| match &entry.event.body {
            EventBody::RevocationRequested {
                credential,
                backend,
                cause: None,
                ..
            } if backend == OPERATOR => ids
                .iter()
                .any(|id| credential.0.rsplit('/').next() == Some(id.as_str())),
            _ => false,
        }))
    }

    /// [`Broker::revoke`] for credentials their holder has replaced with fresh ones: housekeeping,
    /// for which no receipt is written.
    ///
    /// # Errors
    /// As [`Broker::revoke`].
    pub fn retire(&self, ids: &[String], budget: Duration) -> Result<Vec<CascadeReport>, String> {
        self.revoke_as(ids, REPLACED, budget)
    }

    fn revoke_as(
        &self,
        ids: &[String],
        backend: &str,
        budget: Duration,
    ) -> Result<Vec<CascadeReport>, String> {
        // One that cannot be revoked does not keep the others from it.
        let mut errors = Vec::new();
        let mut off_the_log: Vec<(String, Vec<String>, String)> = Vec::new();
        let mut by_session: BTreeMap<String, Vec<Grant>> = BTreeMap::new();
        for id in ids {
            match self.store.grant(id) {
                Ok(Some(grant)) if ledger::is_gateway(&grant.session) => errors.push(format!(
                    "{id} was issued through {}, whose ledger only the running gateway can change: release or quarantine its holder there",
                    grant.session
                )),
                Ok(Some(grant)) => by_session
                    .entry(grant.session.clone())
                    .or_default()
                    .push(grant),
                Ok(None) => errors.push(format!(
                    "the broker has no record of {id}: if it issued it, revoke it at its issuer"
                )),
                Err(error) => errors.push(error),
            }
        }
        if by_session.is_empty() && !errors.is_empty() {
            return Err(errors.join("; "));
        }
        // Every request goes on record before any of them takes time, so that if this process is
        // killed the next hook of any session carries them out.
        for (session, grants) in &by_session {
            let ledger = GuardSession::new(&self.env, session);
            let (refused, recorded): (Vec<&Grant>, Vec<&Grant>) =
                grants.iter().partition(|grant| grant.failed.is_some());
            let nodes: Vec<String> = recorded.iter().map(|grant| grant.node.clone()).collect();
            let mut requests = Vec::new();
            if !nodes.is_empty() {
                // The log may keep this process waiting for longer than it lives.
                let ids: Vec<&str> = recorded.iter().map(|grant| grant.id.as_str()).collect();
                let noted = self.note_request(session, &ids, backend);
                let ask = |nodes: &[String]| {
                    let requested = ledger.revoke_credentials(nodes, backend)?;
                    self.forget_logged(&ledger, &requested);
                    Ok::<_, String>(())
                };
                let mut refused: Vec<(&[String], String)> = ask(&nodes)
                    .err()
                    .map(|error| (&nodes[..], error))
                    .into_iter()
                    .collect();
                // If another process holds the session's lock, each look at the log would wait for it.
                let look = !refused.is_empty() && !ledger.busy();
                if look && nodes.len() > 1 {
                    // A log made anew may know only some of them.
                    let one_by_one = nodes.chunks(1);
                    refused = one_by_one
                        .filter_map(|one| ask(one).err().map(|error| (one, error)))
                        .collect();
                }
                let log = look.then(|| ledger.entries().ok()).flatten();
                requests.push(Ok(()));
                requests.extend(refused.into_iter().map(|(nodes, error)| {
                    noted.clone().map_err(|record| {
                        format!("{error}; and the broker could not record the request: {record}")
                    })?;
                    // A log made anew does not know the credential, and never will.
                    let anew = log
                        .as_ref()
                        .is_some_and(|log| !nodes.iter().any(|node| shows_issue(log, node)));
                    if !anew && !self.ended(session) {
                        off_the_log.push((session.clone(), nodes.to_vec(), error));
                    }
                    Ok(())
                }));
            }
            for grant in refused {
                // The log names one of these only if recording it went wrong halfway.
                let node = std::slice::from_ref(&grant.node);
                requests.push(
                    ledger
                        .revoke_credentials(node, backend)
                        .map(drop)
                        .or_else(|_| self.request_unnamed(&grant.id, budget)),
                );
            }
            for request in requests {
                if let Err(error) = request.and_then(|()| self.store.set_pending(session, Some(0)))
                {
                    let error = format!("session {session}: {error}");
                    if !errors.contains(&error) {
                        errors.push(error);
                    }
                }
            }
        }
        let mut reports: Vec<CascadeReport> = by_session
            .keys()
            .map(|session| self.cascade(session, budget))
            .collect();
        for (session, nodes, error) in off_the_log {
            // Whoever carried it out may have put it into the log by now.
            let ledger = GuardSession::new(&self.env, &session).until(Instant::now());
            let logged = ledger.entries().is_ok_and(|log| {
                let requested = receipt::revocations(&log);
                let logged = |node: &String| requested.iter().any(|one| &one.credential == node);
                nodes.iter().all(logged)
            });
            let error = format!(
                "session {session}: its log could not take the request ({error}), so only the broker's record has it. Ask again once that is repaired, and the log gets it too"
            );
            if !logged && !errors.contains(&error) {
                errors.push(error);
            }
        }
        if let Some(first) = reports.first_mut() {
            first.errors.extend(errors);
        }
        Ok(reports)
    }

    /// Puts a request to revoke a session's grants, and everything derived from them, on the
    /// broker's own record. It waits for no lock, so it is there even if this process is killed next,
    /// and any later hook or `broker verify` carries it out.
    ///
    /// # Errors
    /// Fails if it cannot be written.
    pub fn note_request(&self, session: &str, ids: &[&str], asked_by: &str) -> Result<(), String> {
        let (grants, _) = self.store.session_grants(session);
        let order = next_order(&grants);
        // Parents first: what is derived from one follows it.
        let mut closure: Vec<String> = ids.iter().map(|&id| id.to_owned()).collect();
        let mut at = 0;
        while at < closure.len() {
            let derived: Vec<String> = grants
                .iter()
                .filter(|grant| grant.parent.as_ref() == Some(&closure[at]))
                .filter(|grant| !closure.contains(&grant.id))
                .map(|grant| grant.id.clone())
                .collect();
            closure.extend(derived);
            at += 1;
        }
        let mut errors = Vec::new();
        // First, so that other sessions' hooks find the notes even if this process is killed between
        // them. Again below, as one of those hooks may have looked too early.
        let _ = self.store.set_pending(session, Some(0));
        for (id, order) in closure.iter().zip(order..) {
            if grants
                .iter()
                .any(|grant| &grant.id == id && grant.revocation.is_none())
            {
                errors.extend(self.store.note_request(id, asked_by, order).err());
            }
        }
        errors.extend(self.store.set_pending(session, Some(0)).err());
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("; "))
        }
    }

    /// Removes the notes about a session's credentials that add nothing to its log, which has just
    /// taken the requests for the nodes `new`. One from clearly before the log's request stays: it is
    /// the first, by a process that was stopped or had to wait. It goes when the grant is next saved.
    fn forget_logged(&self, ledger: &dyn Ledger, new: &[String]) {
        let now = now_ms();
        let mut logged: Option<BTreeMap<String, u64>> = None;
        for id in self.store.issued(ledger.id()) {
            let Ok(Some(grant)) = self.store.grant(&id) else {
                continue;
            };
            let Some(first) = grant.asked_ms() else {
                continue;
            };
            let same = if new.contains(&grant.node) {
                // One from later than now is from before the clock was set back.
                now.checked_sub(first).is_some_and(|ms| ms < SAME_TIME_MS)
            } else {
                let logged = logged.get_or_insert_with(|| {
                    let revoked = receipt::revocations(&ledger.entries().unwrap_or_default());
                    let times = revoked.into_iter();
                    times
                        .map(|one| (one.credential, one.requested_ms))
                        .collect()
                });
                // One in the log from later than now is from before the clock was set back, too.
                let at = logged.get(&grant.node);
                at.is_some_and(|&at| at > now || at.saturating_sub(first) < SAME_TIME_MS)
            };
            if same {
                self.store.forget_request(&id);
            }
        }
    }

    /// Requests the revocation of a grant no log names, in the broker's own record.
    fn request_unnamed(&self, id: &str, budget: Duration) -> Result<(), String> {
        let _lock = self.store.lock_within(budget)?;
        match self.store.grant(id)? {
            Some(mut grant) if grant.revocation.is_none() => {
                grant.revocation = Some(Revocation {
                    requested_ms: now_ms(),
                    ..Revocation::default()
                });
                self.store.save(&grant)
            }
            _ => Ok(()),
        }
    }

    /// Carries out the revocations a session's log requests, parents first, and probes each until a
    /// probe sees it dead or `budget` runs out; then records what settled each one in the log and
    /// writes a receipt for each incident with nothing left open. Tries at once even what a failed
    /// try had put off. Waits for another broker process that is already at work, within `budget`.
    pub fn cascade(&self, session: &str, budget: Duration) -> CascadeReport {
        if ledger::is_gateway(session) {
            return CascadeReport {
                session: session.to_owned(),
                errors: vec![gateway_owned(session)],
                ..CascadeReport::default()
            };
        }
        ask_for_lost(&self.env, &self.store, session);
        self.cascade_waiting(&GuardSession::new(&self.env, session), budget, true)
    }

    /// [`Broker::cascade`] for any ledger, such as a gateway's, leaving alone what is not yet due.
    pub fn cascade_in(&self, ledger: &dyn Ledger, budget: Duration) -> CascadeReport {
        self.cascade_waiting(ledger, budget, false)
    }

    fn cascade_waiting(&self, ledger: &dyn Ledger, budget: Duration, now: bool) -> CascadeReport {
        // The wait for the lock counts, so that a budget is what the caller can spare in all.
        let deadline = Instant::now() + budget;
        match self.store.lock_within(budget) {
            Ok(lock) => {
                let left = deadline.saturating_duration_since(Instant::now());
                self.cascade_locked(&lock, ledger, left, now)
            }
            Err(error) => CascadeReport {
                session: ledger.id().to_owned(),
                errors: vec![error],
                ..CascadeReport::default()
            },
        }
    }

    /// Whether `ledger` has a revocation newly queued, or one whose next try is due: what
    /// [`Broker::cascade_in`] would work on.
    #[must_use]
    pub fn has_work(&self, ledger: &dyn Ledger) -> bool {
        has_work(&self.store, ledger)
    }

    /// Whether `ledger` holds the secret of a credential that expired a day ago and whose revocation
    /// nobody asked for. [`Broker::cascade_in`] erases it. Reads every grant.
    #[must_use]
    pub fn has_old_secrets(&self, ledger: &dyn Ledger) -> bool {
        let now = now_ms();
        self.store
            .session_grants(ledger.id())
            .0
            .iter()
            .any(|grant| unasked_and_old(grant, now))
    }

    /// Works on the revocations other sessions left open, for at most [`OTHERS_BUDGET`] in all.
    /// One whose lock is taken is at work itself: it is left for a later call.
    /// Also returns what it could not read.
    fn finish_others(&self, lock: &Lock, sessions: &[String]) -> (Option<String>, Unreadable) {
        let deadline = Instant::now() + OTHERS_BUDGET;
        let mut notices = Vec::new();
        let mut unreadable = Unreadable::default();
        let mut progress = false;
        for session in sessions {
            let left = deadline.saturating_duration_since(Instant::now());
            if left < LEAST_TIME {
                break;
            }
            let ledger = GuardSession::new(&self.env, session).until(deadline);
            if ledger.busy() {
                continue;
            }
            let report = self.cascade_locked(lock, &ledger, left, false);
            progress |= !report.verified.is_empty();
            notices.extend(report.notice_elsewhere());
            unreadable.grants.extend(report.unreadable);
            unreadable.notes.extend(report.damaged);
        }
        // However many sessions wait on a backend that does not answer, they cost one wait. A call
        // that got somewhere is no reason to wait.
        let tries = if out_of_time(deadline) && !progress {
            self.store.others_wait().map_or(0, |(tries, _)| tries) + 1
        } else {
            0
        };
        let _ = self
            .store
            .set_others_wait(tries, now_ms() + backoff_ms(tries, false));
        ((!notices.is_empty()).then(|| notices.join(" ")), unreadable)
    }

    /// Whether a try is due at a revocation of `ledger` that a fence or a person asked for: all but
    /// those of credentials that the launcher replaced, or gave back as it left.
    ///
    /// # Errors
    /// Fails if the log cannot be read.
    fn asked_and_due(&self, ledger: &dyn Ledger) -> Result<bool, String> {
        let entries = ledger.entries()?;
        let own = |backend: &str| matches!(backend, REPLACED | WITHDRAWN);
        let logged: BTreeMap<&str, &str> = entries
            .iter()
            .filter_map(|entry| match &entry.event.body {
                EventBody::RevocationRequested {
                    credential,
                    backend,
                    ..
                } => Some((credential.0.as_str(), backend.as_str())),
                _ => None,
            })
            .collect();
        // The log and the broker's record may name two who asked, one after the other.
        let given_up = |grant: &Grant| {
            let noted = grant.revocation.as_ref();
            let noted = noted.and_then(|revocation| revocation.asked_by.as_deref());
            let logged = logged.get(grant.node.as_str()).copied();
            (logged.is_some() || noted.is_some()) && logged.into_iter().chain(noted).all(own)
        };
        let open: BTreeSet<String> = receipt::revocations(&entries)
            .into_iter()
            .filter(|revoked| revoked.outcome == receipt::Outcome::Open)
            .map(|revoked| revoked.credential)
            .collect();
        let now = now_ms();
        Ok(self
            .store
            .session_grants(ledger.id())
            .0
            .iter()
            .any(|grant| match &grant.revocation {
                None => open.contains(&grant.node) && !given_up(grant),
                Some(_) => !given_up(grant) && grant.next_due(now).is_some_and(|due| due <= now),
            }))
    }

    /// Puts requests into the log that only the broker has on record, if the log takes them now:
    /// whoever made them was stopped, or the log could not be written then. Not those the broker made
    /// itself because a part of the log was lost. Returns whether it asked for any.
    fn log_noted(&self, ledger: &dyn Ledger, log: &[LogEntry]) -> bool {
        let mut known: Option<BTreeSet<String>> = None;
        let mut noted: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for id in self.store.issued(ledger.id()) {
            let Ok(Some(grant)) = self.store.grant(&id) else {
                continue;
            };
            let who = match &grant.revocation {
                Some(revocation) if !settled(revocation) => revocation.asked_by.as_deref(),
                _ => None,
            };
            let Some(who) = who.filter(|who| [OPERATOR, WITHDRAWN, REPLACED].contains(who)) else {
                continue;
            };
            let known = known.get_or_insert_with(|| {
                let requested = receipt::revocations(log).into_iter();
                requested.map(|revoked| revoked.credential).collect()
            });
            if !known.contains(&grant.node) && shows_issue(log, &grant.node) {
                noted.entry(who.to_owned()).or_default().push(grant.node);
            }
        }
        let mut asked = false;
        for (who, nodes) in noted {
            // If the log cannot take them, the broker's record still has the requests. Whatever holds
            // it up would hold up the next one, too.
            if ledger.revoke_credentials(&nodes, &who).is_err() {
                break;
            }
            asked = true;
        }
        asked
    }

    /// Runs what is due, or everything still open if `now`.
    fn cascade_locked(
        &self,
        lock: &Lock,
        ledger: &dyn Ledger,
        budget: Duration,
        now: bool,
    ) -> CascadeReport {
        let session = ledger.id();
        let deadline = Instant::now() + budget;
        let mut report = CascadeReport {
            session: session.to_owned(),
            damaged: self.store.damaged(session),
            ..CascadeReport::default()
        };
        let read = || {
            let queue = ledger.queued_revocations();
            let length = store::log_length(&self.env.store(), session);
            (queue, length, ledger.entries())
        };
        let (mut queue, mut checked, mut log) = read();
        if let Ok(entries) = &log
            && self.log_noted(ledger, entries)
        {
            (queue, checked, log) = read();
        }
        let (queued, queue_read) = match queue {
            Ok(queued) => (queued, true),
            Err(error) => {
                report.errors.push(error);
                (Vec::new(), false)
            }
        };
        // The log decides what is owed. The queue only says that something is: a hook killed
        // between writing the two leaves its request in the log alone.
        let (requests, log_read) = match log {
            Ok(entries) => (receipt::revocations(&entries), true),
            Err(error) => {
                report.errors.push(error);
                (Vec::new(), false)
            }
        };
        report.log_read = log_read;
        let requested: BTreeMap<&str, u64> = requests
            .iter()
            .map(|revoked| (revoked.credential.as_str(), revoked.requested_ms))
            .collect();
        let mut owed: Vec<&str> = requests
            .iter()
            .filter(|revoked| revoked.outcome == receipt::Outcome::Open)
            .map(|revoked| revoked.credential.as_str())
            .collect();
        for node in &queued {
            if !requested.contains_key(node.as_str()) {
                owed.push(node);
            }
        }
        // If this process is killed at work, any session's next hook goes on with it.
        if !owed.is_empty()
            && let Err(error) = self.store.set_pending(session, Some(0))
        {
            report.errors.push(error);
        }
        // Owed, but the broker's record of it cannot be read, so it stays open.
        let mut unreadable: Vec<String> = Vec::new();
        let (mut grants, damaged) = self.store.session_grants(session);
        report.unreadable = damaged;
        let mut next_order = next_order(&grants);
        // Whoever asked for one off the log may have been stopped before it noted what is derived from
        // it. Oldest first, so parents first.
        for index in 0..grants.len() {
            let grant = &grants[index];
            if grant.revocation.is_some()
                || grant.failed.is_some()
                || requested.contains_key(grant.node.as_str())
            {
                continue;
            }
            let parent = grants
                .iter()
                .find(|parent| grant.parent.as_ref() == Some(&parent.id))
                .and_then(|parent| parent.revocation.as_ref())
                .filter(|revocation| revocation.asked_by.is_some());
            if let Some(asked) = parent {
                let derived = Revocation {
                    requested_ms: asked.requested_ms,
                    asked_by: asked.asked_by.clone(),
                    order: next_order,
                    ..Revocation::default()
                };
                next_order += 1;
                grants[index].revocation = Some(derived);
                self.persist(&grants[index], &mut report);
            }
        }
        for node in owed {
            let Some(grant) = grants.iter_mut().find(|grant| grant.node == node) else {
                match self.store.grant_for_node(node) {
                    Err(error) => {
                        report.pending.push((
                            node.to_owned(),
                            format!("its record cannot be read: {error}"),
                        ));
                        report.errors.push(error);
                        unreadable.push(node.to_owned());
                    }
                    // A hook says it once, as it leaves the queue. The log and its receipt keep it
                    // open.
                    Ok(_) if now || queued.iter().any(|queued| queued == node) => {
                        report.errors.push(format!(
                            "the broker has no record of {node}, so it cannot revoke it: revoke it at its issuer"
                        ));
                    }
                    Ok(_) => {}
                }
                continue;
            };
            if grant.revocation.is_none() {
                grant.revocation = Some(Revocation {
                    requested_ms: requested.get(node).copied().unwrap_or_else(now_ms),
                    order: next_order,
                    ..Revocation::default()
                });
                next_order += 1;
                self.persist(grant, &mut report);
            } else if let Some(revocation) = grant.revocation.as_mut()
                && revocation.logged
            {
                // It was dealt with before the log asked for it, or while the log was gone, and the log
                // does not say so.
                revocation.logged = false;
                self.persist(grant, &mut report);
            }
        }
        let ended = self.ended(session);
        // The log cannot say what became of a credential whose revocation it does not request: it never
        // did, or it was lost and made anew.
        let unnamed: BTreeSet<String> = grants
            .iter()
            .filter(|grant| {
                (grant.asked_off_the_log() || log_read && grant.revocation.is_some())
                    && !requested.contains_key(grant.node.as_str())
            })
            .map(|grant| grant.node.clone())
            .collect();
        // What this ledger still has queued is unknown if the queue could not be read, or if the
        // request could not be saved with the grant.
        if queue_read && report.errors.is_empty() {
            self.erase_expired_secrets(lock, session, &mut report);
        }
        // Grants whose revocation is requested and not yet settled in the log.
        let mut work: Vec<usize> = (0..grants.len())
            .filter(|&index| {
                grants[index]
                    .revocation
                    .as_ref()
                    .is_some_and(|revocation| !settled(revocation))
            })
            .collect();
        report.errors.extend(
            report
                .damaged
                .iter()
                .map(|note| format!("{note}: taken as work to do, and written again")),
        );
        // What still works goes before what has expired; then parents before what derives from them.
        let started = now_ms();
        work.sort_by_key(|&index| {
            let grant = &grants[index];
            (
                grant.expires_ms <= started,
                grant.revocation.as_ref().map(|revocation| revocation.order),
            )
        });
        if now {
            for &index in &work {
                if let Some(revocation) = grants[index].revocation.as_mut() {
                    revocation.retry_ms = 0;
                    revocation.next_ms = 0;
                }
            }
        }

        let mut backends: BTreeMap<String, Box<dyn Backend>> = BTreeMap::new();
        let mut sealer: Option<Sealer> = None;
        // Probes that settled nothing: still live, or unclear.
        let mut attempts: Vec<ops::Probe> = Vec::new();

        // Revoke, parents first, each with the broker's own authority.
        for &index in &work {
            let grant = &mut grants[index];
            let Some(revocation) = grant.revocation.as_ref() else {
                continue;
            };
            // One whose grant does not record its issuer is revoked again on each run: "already
            // revoked" may have been another namespace's answer.
            let accepted = revocation.revoked.is_some() && grant.issuer.is_some();
            // One the backend accepted needs nothing more here, unless its secret is gone.
            if revocation.closed() || (accepted && grant.sealed.is_some()) {
                continue;
            }
            if !accepted && grant.believable(revocation.retry_ms, now_ms()) > now_ms() {
                continue;
            }
            if out_of_time(deadline) {
                break;
            }
            let backend = match load_backend(self, &mut backends, &grant.backend) {
                Ok(backend) => backend,
                Err(error) => {
                    put_off(grant, &error);
                    report.errors.push(error);
                    self.persist(grant, &mut report);
                    continue;
                }
            };
            if let Some(error) = issued_elsewhere(grant, backend) {
                put_off(grant, &error);
                report.errors.push(error);
                self.persist(grant, &mut report);
                continue;
            }
            if !backend.revocable() {
                if let Some(revocation) = grant.revocation.as_mut() {
                    revocation.unrevocable = true;
                }
                self.persist(grant, &mut report);
                continue;
            }
            if backend.needs_secret() && grant.sealed.is_none() && grant.expires_ms <= now_ms() {
                // Its secret is gone, so no probe can ever run: it ends without proof.
                if let Some(revocation) = grant.revocation.as_mut() {
                    revocation.expired_ms = Some(now_ms());
                    revocation.error = None;
                }
                self.persist(grant, &mut report);
                continue;
            }
            if accepted {
                continue;
            }
            let secret = match open_secret(self, &mut sealer, grant, backend.needs_secret()) {
                Ok(secret) => secret,
                Err(error) => {
                    put_off(grant, &error);
                    report.errors.push(error);
                    self.persist(grant, &mut report);
                    continue;
                }
            };
            let held = Held {
                handle: &grant.handle,
                secret: secret.as_deref().map(String::as_str),
                deadline: Some(deadline),
            };
            match backend.revoke(held) {
                Ok(detail) => {
                    if let Some(revocation) = grant.revocation.as_mut() {
                        revocation.revoked = Some((now_ms(), detail));
                        revocation.error = None;
                    }
                    self.persist(grant, &mut report);
                }
                Err(error) => {
                    put_off(grant, &error);
                    self.persist(grant, &mut report);
                    if out_of_time(deadline) {
                        self.put_off_rest(&mut grants, &work, index, &mut report);
                    }
                }
            }
        }

        // Probe until each revoked credential is seen dead, or the budget runs out. One that has
        // expired is probed even if the backend never accepted its revocation.
        loop {
            let now = now_ms();
            let due: Vec<usize> = work
                .iter()
                .copied()
                .filter(|&index| {
                    grants[index]
                        .next_probe(now)
                        .is_some_and(|next_ms| next_ms <= now)
                })
                .collect();
            for index in due {
                // The wait of one put off by another that got no answer.
                if out_of_time(deadline)
                    || grants[index]
                        .next_probe(now)
                        .is_none_or(|next_ms| next_ms > now)
                {
                    continue;
                }
                let grant = &mut grants[index];
                let backend = match load_backend(self, &mut backends, &grant.backend) {
                    Ok(backend) => backend,
                    Err(error) => {
                        put_off_probe(grant, &error);
                        report.errors.push(error);
                        self.persist(grant, &mut report);
                        continue;
                    }
                };
                if let Some(error) = issued_elsewhere(grant, backend) {
                    put_off_probe(grant, &error);
                    if !report.errors.contains(&error) {
                        report.errors.push(error);
                    }
                    self.persist(grant, &mut report);
                    continue;
                }
                // Without the secret the probe would show nothing, and must not count as one.
                let secret = match open_secret(self, &mut sealer, grant, backend.needs_secret()) {
                    Ok(secret) => secret,
                    Err(error) => {
                        put_off_probe(grant, &error);
                        report.errors.push(error);
                        self.persist(grant, &mut report);
                        continue;
                    }
                };
                let mut probe = backend::confirmed_probe(
                    backend,
                    Held {
                        handle: &grant.handle,
                        secret: secret.as_deref().map(String::as_str),
                        deadline: Some(deadline),
                    },
                );
                if probe.sight == Sight::Dead && grant.issuer.is_none() {
                    probe.sight = Sight::Unclear;
                    probe.observed = format!(
                        "{}, but the grant does not record which server issued it",
                        probe.observed
                    );
                }
                let at = now_ms();
                let dead = probe.sight == Sight::Dead;
                let live = probe.sight == Sight::Live;
                let expired = at >= grant.expires_ms;
                if !dead {
                    attempts.push(ops::Probe {
                        credential: grant.node.clone(),
                        probe: probe.probe.clone(),
                        observed: probe.observed.clone(),
                        verified: false,
                        live,
                        expires_ms: grant.expiry(),
                        asked_ms: grant.asked_ms(),
                    });
                }
                // The last probe before the secret goes, however late it runs.
                let last = at >= grant.expires_ms.saturating_add(EXPIRED_GRACE_MS);
                if let Some(revocation) = grant.revocation.as_mut() {
                    revocation.attempts += 1;
                    if revocation.revoked.is_some() {
                        // What kept an earlier probe from running is over.
                        revocation.error = None;
                    }
                    revocation.probes.push(record(&probe, at));
                    if revocation.probes.len() > PROBES_KEPT {
                        revocation.probes.remove(0);
                    }
                    if live && expired {
                        revocation.live_after_expiry_ms = Some(at);
                    }
                    if dead {
                        revocation.verified_ms = Some(at);
                    } else if last && revocation.live_after_expiry_ms.is_none() {
                        revocation.expired_ms = Some(at);
                    } else {
                        revocation.next_ms = at + backoff_ms(revocation.attempts, expired);
                    }
                    if revocation.closed() {
                        // Proven dead, or given up on: nothing needs the secret any more.
                        grant.sealed = None;
                    }
                }
                if dead {
                    if expired {
                        report.late.push(grant.node.clone());
                    }
                    report
                        .verified
                        .push((grant.node.clone(), grant.zombie_ms()));
                }
                self.persist(grant, &mut report);
                if probe.sight == Sight::Unclear && out_of_time(deadline) {
                    self.put_off_rest(&mut grants, &work, index, &mut report);
                }
            }
            let waiting: Vec<u64> = work
                .iter()
                .filter_map(|&index| grants[index].next_probe(now_ms()))
                .collect();
            let Some(next) = waiting.iter().min().copied() else {
                break;
            };
            let remaining = deadline.saturating_duration_since(Instant::now());
            let wait = Duration::from_millis(next.saturating_sub(now_ms()));
            if remaining < LEAST_TIME || wait >= remaining {
                break;
            }
            std::thread::sleep(wait.max(Duration::from_millis(10)));
        }

        // Record the attempts, then what settled each revocation the log does not show yet. A
        // revocation leaves the queue only once that is in the log.
        attempts.retain(|probe| !ended && !unnamed.contains(&probe.credential));
        let mut to_log = attempts;
        let mut closings: Vec<ops::Closing> = Vec::new();
        let mut settling: Vec<usize> = Vec::new();
        for &index in &work {
            let grant = &grants[index];
            let Some(revocation) = &grant.revocation else {
                continue;
            };
            if unnamed.contains(&grant.node) {
                if revocation.closed() {
                    note_settled(&mut grants[index], &mut report);
                    self.persist(&grants[index], &mut report);
                }
                continue;
            }
            if ended {
                // Not noted as logged: if the session's record comes back, its log can still say it.
                if revocation.closed() {
                    note_unproven(&grants[index], &mut report);
                }
                continue;
            }
            if revocation.verified_ms.is_some() {
                if let Some(proof) = revocation
                    .probes
                    .iter()
                    .rev()
                    .find(|probe| probe.sight == "dead")
                {
                    to_log.push(ops::Probe {
                        credential: grant.node.clone(),
                        probe: proof.probe.clone(),
                        observed: proof.observed.clone(),
                        verified: true,
                        live: false,
                        expires_ms: grant.expiry(),
                        asked_ms: grant.asked_ms(),
                    });
                    settling.push(index);
                }
            } else if let Some(closing) = closing(grant, revocation) {
                closings.push(closing);
                settling.push(index);
            }
        }
        let mut settled_now: Vec<String> = Vec::new();
        match ledger
            .record_probes(&to_log)
            .and_then(|()| ledger.close_revocations(&closings))
        {
            Ok(()) => {
                for index in settling {
                    let grant = &mut grants[index];
                    settled_now.push(grant.node.clone());
                    note_settled(grant, &mut report);
                    self.persist(grant, &mut report);
                }
            }
            Err(error) => report.errors.push(format!(
                "recording what became of the revocations failed: {error}"
            )),
        }

        // When the next try is due. A record that cannot be read may be repaired by then.
        let mut due: Vec<u64> = unreadable.iter().map(|_| now_ms() + 60_000).collect();
        if !(queue_read && log_read) {
            due.push(now_ms() + 60_000);
        }
        for &index in &work {
            let grant = &grants[index];
            let Some(revocation) = &grant.revocation else {
                continue;
            };
            if ended && revocation.closed() {
                continue;
            }
            due.extend(grant.next_due(now_ms()));
            if settled(revocation) {
                continue;
            }
            let why = if revocation.closed() {
                "settled, but not yet recorded in the session's log".to_owned()
            } else {
                revocation.error.clone().unwrap_or_else(|| {
                    revocation.probes.last().map_or_else(
                        || "not revoked yet".to_owned(),
                        |probe| format!("last probe: {} → {}", probe.probe, probe.observed),
                    )
                })
            };
            if revocation.last_seen_live() {
                report.working.push(grant.node.clone());
                if revocation.attempts >= ZOMBIE_ATTEMPTS {
                    report.zombies.push(grant.node.clone());
                }
                if revocation.live_after_expiry_ms.is_some() {
                    report.overdue.push(grant.node.clone());
                }
            }
            report.pending.push((grant.node.clone(), why));
        }
        // Done with: what the broker has no record of, and what is settled in the log, or as far as it
        // can be without the session's record.
        let done: Vec<String> = queued
            .iter()
            .filter(|node| !unreadable.contains(node))
            .filter(|node| {
                grants
                    .iter()
                    .find(|grant| &grant.node == *node)
                    .is_none_or(|grant| {
                        grant.revocation.as_ref().is_some_and(|revocation| {
                            settled(revocation) || (ended && revocation.closed())
                        })
                    })
            })
            .cloned()
            .collect();
        if let Err(error) = ledger.dequeue_revocations(&done) {
            report.errors.push(error);
        }
        let mut marked = self.store.set_pending(session, due.into_iter().min());
        // Issuing does not wait for the broker's lock, so it may have refused a credential since the
        // grants were read. It saves that before it notes it as pending: looked for only after the
        // note was written, none is missed.
        let asked = |id: &str| {
            grants
                .iter()
                .any(|known| known.id == id && known.revocation.is_some())
        };
        let (now, _) = self.store.session_grants(session);
        if now
            .iter()
            .any(|grant| open_off_the_log(grant) && !asked(&grant.id))
        {
            marked = marked.and_then(|()| self.store.set_pending(session, Some(0)));
        }
        if !ledger::is_gateway(session) && log_read {
            let holds = !unreadable.is_empty() || grants.iter().any(still_to_deal_with);
            // Only once the retry is on record may the log count as looked at.
            marked = marked.and_then(|()| {
                if holds {
                    self.store.set_checked(session, checked)
                } else {
                    self.let_go(session, checked)
                }
            });
        }
        if let Err(error) = marked {
            report.errors.push(error);
        }
        if !settled_now.is_empty() {
            match self.write_receipts(ledger, &settled_now) {
                Ok(paths) => report.receipts = paths,
                Err(error) => report
                    .errors
                    .push(format!("writing the receipt failed: {error}")),
            }
        }
        report
    }

    /// Puts off the other open revocations at the backend of `grants[index]`, which did not answer
    /// it, for as long: each would otherwise cost another call its whole budget to find that out.
    /// One that may still work never waits longer than its own failures could make it.
    fn put_off_rest(
        &self,
        grants: &mut [Grant],
        work: &[usize],
        index: usize,
        report: &mut CascadeReport,
    ) {
        let backend = grants[index].backend.clone();
        let Some(until) = grants[index].next_due(now_ms()) else {
            return;
        };
        let most = now_ms() + backoff_ms(u32::MAX, false);
        for &other in work {
            let grant = &mut grants[other];
            let until = if grant.expires_ms > now_ms() {
                until.min(most)
            } else {
                until
            };
            if other == index || grant.backend != backend {
                continue;
            }
            if let Some(revocation) = grant.revocation.as_mut()
                && !revocation.closed()
            {
                revocation.retry_ms = revocation.retry_ms.max(until);
                revocation.next_ms = revocation.next_ms.max(until);
                self.persist(grant, report);
            }
        }
    }

    /// Stops watching a session's log, unless it was issued a credential meanwhile: issuing does not
    /// wait for the broker's lock.
    fn let_go(&self, session: &str, checked: u64) -> Result<(), String> {
        self.store.let_go(session)?;
        // One that cannot be read may be the session's.
        let (grants, unreadable) = self.store.session_grants(session);
        if !unreadable.is_empty() || grants.iter().any(still_to_deal_with) {
            self.store.set_checked(session, checked)?;
        }
        Ok(())
    }

    /// Erases the kept secrets of credentials that expired a day ago and whose revocation nobody
    /// asked for, and stops watching the logs of sessions with nothing left. One whose revocation
    /// was requested is probed once more first, by the run that works on it.
    fn erase_expired_secrets(&self, _lock: &Lock, session: &str, report: &mut CascadeReport) {
        let now = now_ms();
        let guard = self.env.store();
        let (grants, unreadable) = self.store.read_grants();
        if unreadable.is_empty() {
            for other in self.store.holding().0 {
                let holds = |grant: &Grant| grant.session == other && still_to_deal_with(grant);
                if other != session
                    && !grants.iter().any(holds)
                    && !guard.has_queued_revocations(&other)
                    && !self.store.log_asks(&guard, &other)
                    && let Err(error) = self.let_go(&other, 0)
                {
                    report.errors.push(error);
                }
            }
        }
        for mut grant in grants {
            // Requested, but not yet worked on. Only a gateway can read its own.
            let queued = || {
                grant.session != session
                    && (ledger::is_gateway(&grant.session)
                        || guard.has_queued_revocations(&grant.session)
                        || self.store.log_asks(&guard, &grant.session))
            };
            if unasked_and_old(&grant, now) && !queued() {
                grant.sealed = None;
                self.persist(&grant, report);
            }
        }
    }

    /// Seals the ledger's log and writes a receipt for each incident that one of `settled` belongs
    /// to and that has no revocation left open.
    fn write_receipts(
        &self,
        ledger: &dyn Ledger,
        settled: &[String],
    ) -> Result<Vec<PathBuf>, String> {
        let sealed = ledger.seal_log()?;
        let key_seed = self.env.store().key_seed()?;
        let open: Vec<String> = receipt::revocations(&sealed.entries)
            .into_iter()
            .filter(|revoked| revoked.outcome == receipt::Outcome::Open)
            .map(|revoked| revoked.credential)
            .collect();
        let replaced: Vec<&NodeId> = sealed
            .entries
            .iter()
            .filter_map(|entry| match &entry.event.body {
                EventBody::RevocationRequested {
                    credential,
                    backend,
                    ..
                } if backend == REPLACED => Some(credential),
                _ => None,
            })
            .collect();
        let mut paths = Vec::new();
        for incident in receipt::incidents(&sealed.entries) {
            let has = |nodes: &[String]| incident.credentials.iter().any(|c| nodes.contains(c));
            let housekeeping = incident
                .credentials
                .iter()
                .all(|credential| replaced.iter().any(|node| &node.0 == credential));
            if !has(settled) || has(&open) || housekeeping {
                continue;
            }
            let bundle = receipt::build(ledger.id(), sealed.clone(), &incident, &key_seed)?;
            let path = self.store.receipt_path(ledger.id(), incident.seq);
            if let Some(dir) = path.parent() {
                std::fs::create_dir_all(dir).map_err(|error| error.to_string())?;
            }
            let text = serde_json::to_string_pretty(&bundle).map_err(|error| error.to_string())?;
            sanitaire_guard::store::write_atomic(&path, text.as_bytes())?;
            paths.push(path);
        }
        Ok(paths)
    }

    fn persist(&self, grant: &Grant, report: &mut CascadeReport) {
        if let Err(error) = self.store.save(grant) {
            report.errors.push(error);
        }
    }
}

/// Why the broker leaves a gateway's ledger alone outside the gateway.
fn gateway_owned(id: &str) -> String {
    format!(
        "{id}'s ledger belongs to the running gateway, which carries out its revocations and writes its receipts"
    )
}

fn load_backend<'a>(
    broker: &Broker,
    backends: &'a mut BTreeMap<String, Box<dyn Backend>>,
    name: &str,
) -> Result<&'a dyn Backend, String> {
    if !backends.contains_key(name) {
        let backend = broker.backend(name)?;
        backends.insert(name.to_owned(), backend);
    }
    backends
        .get(name)
        .map(AsRef::as_ref)
        .ok_or_else(|| format!("no backend named {name}"))
}

/// Why the configured backend can do nothing for `grant`, if another server issued it. That
/// server's answer shows nothing about the credential, and a kept secret must not be sent there.
fn issued_elsewhere(grant: &Grant, backend: &dyn Backend) -> Option<String> {
    let server = backend.issuer();
    let same = match &server {
        Some(server) => grant.issued_by(server),
        None => !grant.revocable,
    };
    // Not which namespace: somebody may have pasted a token there.
    let address = |issuer: &str| issuer.split(' ').next().unwrap_or_default().to_owned();
    (!same).then(|| {
        let from = grant.issuer.as_deref().map(address);
        let now = server.as_deref().map(address);
        let elsewhere = if from.is_some() && from == now {
            "another namespace there"
        } else {
            now.as_deref().unwrap_or("no server")
        };
        format!(
            "{}: issued by {}, but backend {name} in {CONFIG_FILE} now names {elsewhere}, which can neither revoke it nor show that it is dead. Point {name} back, or revoke it by hand where it was issued",
            grant.id,
            from.as_deref().unwrap_or("another server"),
            name = grant.backend
        )
    })
}

fn open_secret(
    broker: &Broker,
    sealer: &mut Option<Sealer>,
    grant: &Grant,
    needed: bool,
) -> Result<Option<Zeroizing<String>>, String> {
    if !needed {
        return Ok(None);
    }
    let sealed = grant.sealed.as_deref().ok_or_else(|| {
        format!(
            "{}: the secret was not kept, so it cannot be revoked here",
            grant.id
        )
    })?;
    if sealer.is_none() {
        *sealer = Some(broker.sealer()?);
    }
    sealer
        .as_ref()
        .ok_or_else(|| "no sealer".to_owned())?
        .open(&grant.id, sealed)
        .map(Some)
}

/// Notes that nothing is left to do about a revocation, and what the user has to know of it.
fn note_settled(grant: &mut Grant, report: &mut CascadeReport) {
    let Some(revocation) = grant.revocation.as_mut() else {
        return;
    };
    revocation.logged = true;
    note_unproven(grant, report);
}

/// Notes a revocation that ended without proof.
fn note_unproven(grant: &Grant, report: &mut CascadeReport) {
    let Some(revocation) = &grant.revocation else {
        return;
    };
    if revocation.unrevocable {
        report.rotate.push(grant.node.clone());
    } else if revocation.expired_ms.is_some() {
        report.expired.push(grant.node.clone());
    }
}

/// The place in the request order after those of all `grants`.
fn next_order(grants: &[Grant]) -> u64 {
    grants
        .iter()
        .filter_map(|grant| grant.revocation.as_ref())
        .map(|revocation| revocation.order + 1)
        .max()
        .unwrap_or(0)
}

/// Whether a revocation is not finished that only the broker's record may show.
fn open_off_the_log(grant: &Grant) -> bool {
    grant.asked_off_the_log()
        && grant
            .revocation
            .as_ref()
            .is_some_and(|revocation| !settled(revocation))
}

/// Whether a revocation is finished, with or without proof, and recorded in the log.
fn settled(revocation: &Revocation) -> bool {
    revocation.settled()
}

/// Whether a grant may still need work: its revocation is open, or could still be requested while
/// the credential or its kept secret matters.
fn still_to_deal_with(grant: &Grant) -> bool {
    match &grant.revocation {
        Some(revocation) => !revocation.settled(),
        None => grant.expires_ms.saturating_add(EXPIRED_GRACE_MS) > now_ms(),
    }
}

/// Whether a credential may still work and no request to revoke it is on record. One that was refused
/// and has nothing to revoke is nobody's.
fn unasked_and_live(grant: &Grant) -> bool {
    grant.revocation.is_none() && grant.failed.is_none() && grant.expires_ms > now_ms()
}

/// [`unasked_and_live`], or expired less than a day ago: its server may not heed that, and a probe can
/// still tell.
fn unasked_and_kept(grant: &Grant) -> bool {
    grant.revocation.is_none() && grant.failed.is_none() && still_to_deal_with(grant)
}

/// What the guard keeps about a session, to tell whether its log was lost or cut back.
#[derive(Default)]
struct Records {
    /// None if it is gone or cannot be read.
    state: Option<State>,
    log: Vec<LogEntry>,
}

impl Records {
    /// Reads the state first. The guard writes it after the log, so the log knows all that it says.
    fn of(env: &Env, session: &str) -> Result<Self, String> {
        let state = env.store().peek(session).unwrap_or_default();
        let log = store::read_log(&env.store(), session)?;
        Ok(Self { state, log })
    }

    /// Whether the log requests the revocation of the credential `node`.
    fn requests(&self, node: &str) -> bool {
        self.log.iter().any(|entry| {
            matches!(&entry.event.body, EventBody::RevocationRequested { credential, .. } if credential.0 == node)
        })
    }

    /// Whether the log says that a fence leaves the credential `node` alone.
    fn is_low(&self, node: &str) -> bool {
        self.log.iter().any(|entry| {
            matches!(&entry.event.body, EventBody::NodeRegistered { node: registered, sensitivity: Some(Sensitivity::Low), .. }
                if registered.0 == node)
        })
    }

    /// Whether a request to revoke a grant may have been lost with a part of the log: that does not
    /// show the issue, or the request that the exposure of its holder made.
    fn lost_request(&self, grant: &Grant) -> bool {
        let exposed = || {
            let state = self.state.as_ref();
            state.is_some_and(|state| exposed(state, &grant.holder)) && !self.is_low(&grant.node)
        };
        !self.requests(&grant.node) && (!shows_issue(&self.log, &grant.node) || exposed())
    }
}

/// Whether an agent has read untrusted content since it was last released. If its log was cut back,
/// the guard takes it for clean again, but still knows what it read.
fn exposed(state: &State, agent: &str) -> bool {
    state.compromised(agent) || !state.sources_of(agent).is_empty()
}

/// Whether a log shows that the gate let an agent obtain the credential `node`, the last thing it
/// records of an issue. Its name elsewhere, as in a subagent's, says nothing.
fn shows_issue(log: &[LogEntry], node: &str) -> bool {
    log.iter().any(|entry| {
        matches!(&entry.event.body, EventBody::Decision { action, resource: Some(resource), verdict: Verdict::Allow, .. }
            if action == "request_credential" && resource.0 == node)
    })
}

/// Requests, on the broker's own record, what the fence of an exposed session asked for or could not,
/// if its log does not show that because it was lost or cut back. If it does not show the issue
/// either, which agent holds the credential is lost with it, so any fence of the session counts. Every
/// hook of a session that holds a credential does this, so it reads the log only if something changed,
/// and no other session's grants.
fn ask_for_lost(env: &Env, store: &Store, session: &str) {
    if ledger::is_gateway(session) || !store.holds(session) {
        return;
    }
    let guard = env.store();
    let Ok(Some(state)) = guard.peek::<State>(session) else {
        return;
    };
    let agents: Vec<&String> = state
        .agents
        .keys()
        .filter(|agent| exposed(&state, agent))
        .collect();
    if agents.is_empty() {
        return;
    }
    let exposures = serde_json::to_vec(&(agents, &state.exposures)).unwrap_or_default();
    // Before anything is read, so what comes later counts as a change.
    let (now, same) = store.whole(&guard, session, &exposures);
    if same {
        return;
    }
    let (being_issued, issued): (Vec<String>, Vec<String>) = store
        .issued(session)
        .into_iter()
        .partition(|id| store.is_being_issued(id));
    let read: Vec<_> = issued.iter().map(|id| store.grant(id)).collect();
    let mut whole = being_issued.is_empty() && read.iter().all(Result::is_ok);
    let grants: Vec<Grant> = read
        .into_iter()
        .filter_map(|grant| grant.ok().flatten())
        .collect();
    let log = if grants.iter().any(unasked_and_kept) {
        store::read_log(&guard, session)
    } else {
        Ok(Vec::new())
    };
    // One that cannot be read shows nothing, unless another process is just writing to it: then the
    // next call looks again.
    if log.is_err() && GuardSession::new(env, session).busy() {
        return;
    }
    whole &= log.is_ok();
    let kept = Records {
        state: Some(state),
        log: log.unwrap_or_default(),
    };
    let mut asked: BTreeSet<&str> = BTreeSet::new();
    // Oldest first, so parents first.
    for (grant, order) in grants.iter().zip(next_order(&grants)..) {
        // What is derived from one goes with it.
        let derived = grant
            .parent
            .as_deref()
            .is_some_and(|parent| asked.contains(parent));
        if !unasked_and_kept(grant) || !(derived || kept.lost_request(grant)) {
            continue;
        }
        asked.insert(&grant.id);
        // First, as in [`Broker::note_request`].
        let _ = store.set_pending(session, Some(0));
        // If it cannot be written, the next call tries again.
        whole &= store
            .note_request(&grant.id, FENCED, order)
            .and_then(|()| store.set_pending(session, Some(0)))
            .is_ok();
    }
    if whole {
        let _ = store.set_whole(session, &now);
    }
}

/// Whether a grant's secret is still kept a day after the expiry, though its revocation was never
/// taken up.
fn unasked_and_old(grant: &Grant, now: u64) -> bool {
    grant.sealed.is_some()
        && grant.revocation.is_none()
        && grant.expires_ms.saturating_add(EXPIRED_GRACE_MS) <= now
}

/// Whether too little time is left to start another request.
fn out_of_time(deadline: Instant) -> bool {
    deadline.saturating_duration_since(Instant::now()) < LEAST_TIME
}

/// What to record when a revocation ends without proof, or `None` while it is open.
fn closing(grant: &Grant, revocation: &Revocation) -> Option<ops::Closing> {
    let (outcome, detail) = if revocation.unrevocable {
        (
            Unproven::CannotRevoke,
            "a static secret: its backend cannot revoke or probe it. Rotate it at its issuer"
                .to_owned(),
        )
    } else if revocation.expired_ms.is_some() {
        let detail = match (revocation.probes.last(), &revocation.error) {
            (None, Some(error)) => format!("it expired, and no probe ran: {error}"),
            (None, None) => {
                "it expired, and its secret was no longer kept, so no probe ran".to_owned()
            }
            (Some(probe), error) => format!(
                "it expired, and none of {} probe{} saw it dead; the last: {} -> {}{}",
                revocation.attempts,
                if revocation.attempts == 1 { "" } else { "s" },
                probe.probe,
                probe.observed,
                error
                    .as_ref()
                    .map_or_else(String::new, |error| format!("; then: {error}"))
            ),
        };
        (Unproven::Expired, detail)
    } else {
        return None;
    };
    Some(ops::Closing {
        credential: grant.node.clone(),
        outcome,
        expires_ms: grant.expiry(),
        asked_ms: grant.asked_ms(),
        detail,
    })
}

/// Puts off a probe that cannot run. If it was the last one, a day after the expiry, there is
/// nothing to wait for: the revocation ends without proof, and the secret goes. One seen working
/// after its expiry stays open.
fn put_off_probe(grant: &mut Grant, error: &str) {
    note_error(grant, error);
    let now = now_ms();
    if let Some(revocation) = grant.revocation.as_mut() {
        revocation.next_ms = now + 60_000;
        if now >= grant.expires_ms.saturating_add(EXPIRED_GRACE_MS)
            && revocation.live_after_expiry_ms.is_none()
        {
            revocation.expired_ms = Some(now);
            grant.sealed = None;
        }
    }
}

fn note_error(grant: &mut Grant, error: &str) {
    if let Some(revocation) = grant.revocation.as_mut() {
        revocation.error = Some(error.to_owned());
    }
}

/// Notes a failure to revoke, and when to try again. The wait is on disk, so sessions share it.
fn put_off(grant: &mut Grant, error: &str) {
    note_error(grant, error);
    let expired = grant.expires_ms <= now_ms();
    if let Some(revocation) = grant.revocation.as_mut() {
        revocation.tries += 1;
        revocation.retry_ms = now_ms() + backoff_ms(revocation.tries, expired);
    }
}

fn record(probe: &Probe, at_ms: u64) -> ProbeRecord {
    ProbeRecord {
        at_ms,
        probe: probe.probe.clone(),
        observed: probe.observed.clone(),
        sight: match probe.sight {
            Sight::Live => "live",
            Sight::Dead => "dead",
            Sight::Unclear => "unclear",
        }
        .to_owned(),
    }
}

/// The wait after try number `tries`: 250 ms, doubling, at most a minute, or an hour once the
/// credential has expired.
fn backoff_ms(tries: u32, expired: bool) -> u64 {
    let most = if expired {
        store::LONGEST_WAIT_EXPIRED_MS
    } else {
        store::LONGEST_WAIT_MS
    };
    (250u64 << tries.saturating_sub(1).min(14)).min(most)
}

/// Whether a ledger has a revocation newly queued, or one whose next try is due.
fn has_work(store: &Store, ledger: &dyn Ledger) -> bool {
    let queued = || ledger.queued_revocations().unwrap_or_default();
    match store.pending_due(ledger.id()) {
        None => !queued().is_empty(),
        Some(due) if due <= now_ms() => true,
        // Not due, but a later fence may have queued another credential.
        Some(_) => queued().iter().any(|node| {
            matches!(store.grant_for_node(node), Ok(Some(grant)) if grant.revocation.is_none())
        }),
    }
}

/// Once per session, looks for requests other sessions lost, and marks them pending for hooks to
/// work on. It reads what the logs of sessions still holding a credential gained since they were
/// last checked. Returns what it could not read.
fn look_for_lost(env: &Env, store: &Store, session: &str) -> Unreadable {
    let guard = env.store();
    let dir = guard.session_dir(session);
    let looked = dir.join(LOOKED);
    if looked.exists() || !dir.exists() {
        return Unreadable::default();
    }
    let (grants, damaged) = store.read_grants();
    let mut unreadable = Unreadable {
        grants: damaged,
        notes: Vec::new(),
    };
    // No log names these, so only their records say that they are open.
    for grant in grants.iter().filter(|grant| open_off_the_log(grant)) {
        if !store.has_pending(&grant.session) {
            let _ = store.set_pending(&grant.session, Some(0));
        }
    }
    let (holding, unlisted) = store.holding();
    unreadable.grants.extend(unlisted);
    for other in holding {
        let damaged = store.damaged(&other);
        if other != session
            && !store.has_pending(&other)
            && (!damaged.is_empty()
                || guard.has_queued_revocations(&other)
                || store.log_asks(&guard, &other))
        {
            let _ = store.set_pending(&other, Some(0));
        }
        unreadable.notes.extend(damaged);
    }
    let _ = std::fs::write(looked, "");
    unreadable
}

/// Files of the broker that a hook could not read.
#[derive(Debug, Default)]
struct Unreadable {
    /// Grants'.
    grants: Vec<String>,
    /// The broker's own notes, which a run writes again.
    notes: Vec<String>,
}

impl Unreadable {
    /// Names those that neither `said` nor an earlier call of the session did: whichever session
    /// they belong to, its user may never see a call of its own again.
    fn notice(mut self, env: &Env, session: &str, said: Option<&str>) -> Option<String> {
        if self.grants.is_empty() && self.notes.is_empty() {
            return None;
        }
        let path = env.store().session_dir(session).join(LOOKED);
        let mut named = std::fs::read_to_string(&path).unwrap_or_default();
        for files in [&mut self.grants, &mut self.notes] {
            files.sort();
            files.dedup();
            files.retain(|file| {
                !named.lines().any(|line| line == file)
                    && said.is_none_or(|said| !said.contains(file))
            });
            for file in files {
                named.push_str(file);
                named.push('\n');
            }
        }
        let _ = std::fs::write(path, named);
        let mut parts = Vec::new();
        if !self.grants.is_empty() {
            parts.push(format!(
                "sanitaire broker cannot read {}. {UNREADABLE_HELP}.",
                self.grants.join("; ")
            ));
        }
        if !self.notes.is_empty() {
            parts.push(format!(
                "sanitaire broker could not read {}, took it as work to do, and writes it again.",
                self.notes.join("; ")
            ));
        }
        (!parts.is_empty()).then(|| parts.join(" "))
    }
}

/// Every session the guard has a directory for, also one whose `session.json` is gone: its log may
/// still ask for a revocation.
fn session_dirs(guard: &sanitaire_guard::store::Store) -> Vec<String> {
    let any = guard.session_dir("any");
    any.parent()
        .and_then(|dir| std::fs::read_dir(dir).ok())
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .filter(|entry| entry.path().is_dir())
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect()
}

/// The revoker the hook uses. It runs the revocations this session owes within the configured
/// budget. If there are none, it spends at most a second on those other sessions left open. With
/// neither, it costs a few file checks.
#[derive(Debug, Clone, Copy, Default)]
pub struct BrokerRevoker;

impl Revoker for BrokerRevoker {
    fn revoke(&self, env: &Env, session: &str) -> Option<String> {
        let store = Store::new(&env.state);
        let mut unreadable = look_for_lost(env, &store, session);
        ask_for_lost(env, &store, session);
        let (said, more) = work(env, &store, session);
        unreadable.grants.extend(more.grants);
        unreadable.notes.extend(more.notes);
        let unreadable = unreadable.notice(env, session, said.as_deref());
        let said = match (said, unreadable) {
            (Some(said), Some(unreadable)) => Some(format!("{said} {unreadable}")),
            (said, unreadable) => said.or(unreadable),
        };
        // It may quote a server, and is shown in a terminal.
        said.map(|said| escape(&said).into_owned())
    }
}

/// What a hook call does: the session's own work, or else what others left open. Returns what to say
/// about it, and what others' files it could not read.
fn work(env: &Env, store: &Store, session: &str) -> (Option<String>, Unreadable) {
    // Another process may hold the session's lock.
    let brief = GuardSession::new(env, session).until(Instant::now() + OTHERS_BUDGET);
    let own = has_work(store, &brief) || store.log_asks(&env.store(), session);
    let now = now_ms();
    let mut unlisted = Unreadable::default();
    let others: Vec<String> = if own || store.others_wait().is_some_and(|(_, next)| next > now) {
        Vec::new()
    } else {
        let (pending, unreadable) = store.pending();
        unlisted.grants = unreadable;
        pending
            .into_iter()
            .filter(|(other, due)| other != session && *due <= now && !ledger::is_gateway(other))
            .map(|(other, _)| other)
            .collect()
    };
    if !own && others.is_empty() {
        return (None, unlisted);
    }
    let own_only = |said: Option<String>| (said, Unreadable::default());
    let problem = |problem: String| own_only(own.then_some(problem));
    match Broker::open(env) {
        Ok(Some(broker)) => {
            // Another broker process is already at work; what is owed keeps until a later call.
            match broker.store.try_lock() {
                Ok(Some(lock)) if own => {
                    let mut budget = Duration::from_millis(broker.config.budget_ms());
                    let mut ledger = GuardSession::new(env, session).until(Instant::now() + budget);
                    // A clean session has work to go on with, and what the launcher replaced or gave
                    // back can wait. What a fence or a person asked for cannot, unless the wait until
                    // the next try cannot be saved: then every call would wait.
                    if matches!(ops::fenced(env, session), Ok(None)) {
                        let short = budget.min(OTHERS_BUDGET);
                        let limited = ledger.clone().until(Instant::now() + short);
                        // If its log cannot be read just now, there is little to do.
                        if !broker.asked_and_due(&limited).unwrap_or(false) || !store.can_save() {
                            budget = short;
                            ledger = limited;
                        }
                    }
                    let report = broker.cascade_locked(&lock, &ledger, budget, false);
                    let unreadable = Unreadable {
                        grants: report.unreadable.clone(),
                        notes: Vec::new(),
                    };
                    (report.notice(), unreadable)
                }
                Ok(Some(lock)) => broker.finish_others(&lock, &others),
                Ok(None) => own_only(None),
                Err(error) => problem(format!("sanitaire broker cannot revoke: {error}")),
            }
        }
        Ok(None) => problem(format!(
            "sanitaire broker: credentials are queued for revocation but {CONFIG_FILE} is missing, so nothing can revoke them. Restore it and run `sanitaire broker verify`."
        )),
        Err(error) => problem(format!("sanitaire broker cannot revoke: {error}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_doubles_to_a_minute_and_to_an_hour_after_expiry() {
        assert_eq!(backoff_ms(1, false), 250);
        assert_eq!(backoff_ms(2, false), 500);
        assert_eq!(backoff_ms(5, false), 4000);
        assert_eq!(backoff_ms(20, false), 60_000);
        assert_eq!(backoff_ms(5, true), 4000);
        assert_eq!(backoff_ms(40, true), 3_600_000);
    }
}
