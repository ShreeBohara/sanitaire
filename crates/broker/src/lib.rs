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
    collections::BTreeMap,
    path::PathBuf,
    time::{Duration, Instant},
};

use sanitaire_guard::{
    Env, Revoker,
    engine::{BROKER_CREDENTIALS, now_ms},
    ops,
};
use sanitaire_schema::Unproven;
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
    /// What went wrong along the way.
    pub errors: Vec<String>,
    /// The receipts written, one for each incident with nothing left open.
    pub receipts: Vec<PathBuf>,
}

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
        let parts = self.clauses(
            "this session held",
            "retried on this session's later calls and by `sanitaire broker verify`",
        );
        Some(format!("sanitaire broker: {}.", parts.join("; ")))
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

    /// Carries out the queued and pending revocations of every session that has any. Also erases the
    /// old secrets of credentials whose revocation nobody asked for.
    #[must_use]
    pub fn cascade_all(&self, budget: Duration) -> Vec<CascadeReport> {
        // A gateway's ledger is locked by the running gateway, which carries out its own.
        let mut sessions: Vec<String> = self
            .store
            .pending_sessions()
            .into_iter()
            .filter(|session| !ledger::is_gateway(session))
            .collect();
        for (session, _) in self.env.store().sessions() {
            if self.env.store().has_queued_revocations(&session) && !sessions.contains(&session) {
                sessions.push(session);
            }
        }
        let mut reports: Vec<CascadeReport> = sessions
            .iter()
            .map(|session| self.cascade(session, budget))
            .collect();
        let mut erasing = CascadeReport {
            session: "(any): erasing old secrets".to_owned(),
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
    /// cannot be recorded. In the last two cases the credential is revoked again at once.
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
            .transpose()?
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
        };
        let undo = |why: String| {
            let undone = match backend.revoke(held) {
                Ok(_) => "it was revoked again".to_owned(),
                Err(error) => format!("revoking it again failed too ({error}): revoke it by hand"),
            };
            Err(format!("{why}; {undone}"))
        };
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
            if let Err(error) = backend.control() {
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
        let grant = Grant {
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
            principal,
            act,
        };
        if let Err(error) = self.store.save(&grant) {
            return undo(format!("could not save the grant ({error})"));
        }
        let journal = json!({
            "at_ms": now,
            "event": "broker-issue",
            "grant": grant.id,
            "credential": grant.credential,
            "holder": grant.holder,
        });
        if let Err(error) = issuing.record(journal) {
            let result = undo(format!(
                "could not record the grant in the session's log ({error})"
            ));
            let _ = std::fs::remove_file(
                self.store
                    .root()
                    .join("grants")
                    .join(format!("{}.json", grant.id)),
            );
            return result;
        }
        Ok(Issued {
            grant,
            secret: minted.secret,
        })
    }

    /// What the evidence log says became of every revocation requested in a session, in request
    /// order: what is recorded, whoever did the work.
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
        {
            return Err(format!("the guard has no session {session}"));
        }
        Ok(receipt::revocations(
            &GuardSession::new(&self.env, session).entries()?,
        ))
    }

    /// Revocations still open in any session, as recorded, each with its session; and what could
    /// not be read. Revokes and probes nothing.
    #[must_use]
    pub fn still_open(&self) -> (Vec<(String, String)>, Vec<String>) {
        let (grants, mut errors) = self.store.read_grants();
        let mut open: Vec<(String, String)> = grants
            .iter()
            .filter(|grant| {
                grant
                    .revocation
                    .as_ref()
                    .is_some_and(|revocation| !revocation.settled())
            })
            .map(|grant| (grant.session.clone(), grant.node.clone()))
            .collect();
        for (session, _) in self.env.store().sessions() {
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
        (open, errors)
    }

    /// Requests revocation of grants (and what was derived from them) through their sessions'
    /// kernels, then runs the revocation for each session.
    ///
    /// # Errors
    /// Fails if a grant is unknown or its session's kernel refuses.
    pub fn revoke(&self, ids: &[String], budget: Duration) -> Result<Vec<CascadeReport>, String> {
        let mut by_session: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for id in ids {
            let grant = self
                .store
                .grant(id)?
                .ok_or_else(|| format!("no grant {id}"))?;
            if ledger::is_gateway(&grant.session) {
                return Err(format!(
                    "{id} was issued through {}, whose ledger only the running gateway can change: release or quarantine its holder there",
                    grant.session
                ));
            }
            by_session
                .entry(grant.session.clone())
                .or_default()
                .push(grant.node);
        }
        let mut reports = Vec::new();
        for (session, nodes) in by_session {
            let ledger = GuardSession::new(&self.env, &session);
            ledger.revoke_credentials(&nodes, "sanitaire-broker")?;
            reports.push(self.cascade_in(&ledger, budget));
        }
        Ok(reports)
    }

    /// Carries out a session's queued revocations, parents first, and probes each until a probe
    /// sees it dead or `budget` runs out; then records what settled each one in the session's
    /// evidence log and writes a receipt for each incident with nothing left open. Waits for
    /// another broker process that is already at work.
    pub fn cascade(&self, session: &str, budget: Duration) -> CascadeReport {
        if ledger::is_gateway(session) {
            return CascadeReport {
                session: session.to_owned(),
                errors: vec![gateway_owned(session)],
                ..CascadeReport::default()
            };
        }
        self.cascade_in(&GuardSession::new(&self.env, session), budget)
    }

    /// [`Broker::cascade`] for any ledger, such as a gateway's.
    pub fn cascade_in(&self, ledger: &dyn Ledger, budget: Duration) -> CascadeReport {
        match self.store.lock() {
            Ok(lock) => self.cascade_locked(&lock, ledger, budget),
            Err(error) => CascadeReport {
                session: ledger.id().to_owned(),
                errors: vec![error],
                ..CascadeReport::default()
            },
        }
    }

    /// Whether `ledger` has revocations queued or still to verify: what [`Broker::cascade_in`]
    /// would work on.
    #[must_use]
    pub fn has_work(&self, ledger: &dyn Ledger) -> bool {
        self.store.has_pending(ledger.id())
            || ledger
                .queued_revocations()
                .is_ok_and(|queued| !queued.is_empty())
    }

    fn cascade_locked(&self, lock: &Lock, ledger: &dyn Ledger, budget: Duration) -> CascadeReport {
        let session = ledger.id();
        let deadline = Instant::now() + budget;
        let mut report = CascadeReport {
            session: session.to_owned(),
            ..CascadeReport::default()
        };
        let (queued, queue_read) = match ledger.queued_revocations() {
            Ok(queued) => (queued, true),
            Err(error) => {
                report.errors.push(error);
                (Vec::new(), false)
            }
        };
        let mut grants = self.store.session_grants(session);
        let mut next_order = grants
            .iter()
            .filter_map(|grant| {
                grant
                    .revocation
                    .as_ref()
                    .map(|revocation| revocation.order + 1)
            })
            .max()
            .unwrap_or(0);
        // When each was requested, read from the log only when there is something new.
        let mut requested: Option<BTreeMap<String, u64>> = None;
        for node in &queued {
            if let Some(grant) = grants.iter_mut().find(|grant| &grant.node == node)
                && grant.revocation.is_none()
            {
                let requested = requested.get_or_insert_with(|| match ledger.entries() {
                    Ok(entries) => receipt::revocations(&entries)
                        .into_iter()
                        .map(|revoked| (revoked.credential, revoked.requested_ms))
                        .collect(),
                    Err(error) => {
                        report.errors.push(error);
                        BTreeMap::new()
                    }
                });
                grant.revocation = Some(Revocation {
                    requested_ms: requested.get(node).copied().unwrap_or_else(now_ms),
                    order: next_order,
                    ..Revocation::default()
                });
                next_order += 1;
                self.persist(grant, &mut report);
            }
        }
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
        work.sort_by_key(|&index| {
            grants[index]
                .revocation
                .as_ref()
                .map(|revocation| revocation.order)
        });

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
            if Instant::now() >= deadline {
                break;
            }
            let backend = match load_backend(self, &mut backends, &grant.backend) {
                Ok(backend) => backend,
                Err(error) => {
                    note_error(grant, &error);
                    report.errors.push(error);
                    self.persist(grant, &mut report);
                    continue;
                }
            };
            if let Some(error) = issued_elsewhere(grant, backend) {
                note_error(grant, &error);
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
                    note_error(grant, &error);
                    report.errors.push(error);
                    self.persist(grant, &mut report);
                    continue;
                }
            };
            let held = Held {
                handle: &grant.handle,
                secret: secret.as_deref().map(String::as_str),
            };
            let outcome = backend.revoke(held);
            if let Some(revocation) = grant.revocation.as_mut() {
                match outcome {
                    Ok(detail) => {
                        revocation.revoked = Some((now_ms(), detail));
                        revocation.error = None;
                    }
                    Err(error) => revocation.error = Some(error),
                }
            }
            self.persist(grant, &mut report);
        }

        // Probe until each revoked credential is seen dead, or the budget runs out. One that has
        // expired is probed even if the backend never accepted its revocation.
        loop {
            let now = now_ms();
            let due: Vec<usize> = work
                .iter()
                .copied()
                .filter(|&index| {
                    to_probe(&grants[index], now).is_some_and(|next_ms| next_ms <= now)
                })
                .collect();
            for index in due {
                if Instant::now() >= deadline {
                    break;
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
                        revocation.next_ms = at + backoff_ms(revocation.attempts);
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
            }
            let waiting: Vec<u64> = work
                .iter()
                .filter_map(|&index| to_probe(&grants[index], now_ms()))
                .collect();
            let Some(next) = waiting.iter().min().copied() else {
                break;
            };
            let remaining = deadline.saturating_duration_since(Instant::now());
            let wait = Duration::from_millis(next.saturating_sub(now_ms()));
            if remaining.is_zero() || wait >= remaining {
                break;
            }
            std::thread::sleep(wait.max(Duration::from_millis(10)));
        }

        // Record the attempts, then what settled each revocation the log does not show yet. A
        // revocation leaves the queue only once that is in the log.
        let mut to_log = attempts;
        let mut closings: Vec<ops::Closing> = Vec::new();
        let mut settling: Vec<usize> = Vec::new();
        for &index in &work {
            let grant = &grants[index];
            let Some(revocation) = &grant.revocation else {
                continue;
            };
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
                    if let Some(revocation) = grant.revocation.as_mut() {
                        revocation.logged = true;
                        if revocation.unrevocable {
                            report.rotate.push(grant.node.clone());
                        } else if revocation.expired_ms.is_some() {
                            report.expired.push(grant.node.clone());
                        }
                    }
                    self.persist(grant, &mut report);
                }
            }
            Err(error) => report.errors.push(format!(
                "recording what became of the revocations failed: {error}"
            )),
        }

        for &index in &work {
            let grant = &grants[index];
            let Some(revocation) = &grant.revocation else {
                continue;
            };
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
        // Done with: what the broker did not issue, and what is settled in the log.
        let done: Vec<String> = queued
            .iter()
            .filter(|node| {
                grants
                    .iter()
                    .find(|grant| &grant.node == *node)
                    .is_none_or(|grant| grant.revocation.as_ref().is_some_and(settled))
            })
            .cloned()
            .collect();
        if let Err(error) = ledger.dequeue_revocations(&done) {
            report.errors.push(error);
        }
        if let Err(error) = self.store.set_pending(session, !report.pending.is_empty()) {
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

    /// Erases the kept secrets of credentials that expired a day ago and whose revocation nobody
    /// asked for. One whose revocation was requested is probed once more first, by the run that
    /// works on it.
    fn erase_expired_secrets(&self, _lock: &Lock, session: &str, report: &mut CascadeReport) {
        let now = now_ms();
        for mut grant in self.store.grants() {
            // Requested, but not yet taken off its session's queue. Only a gateway can read its
            // own.
            let queued = || {
                grant.session != session
                    && (ledger::is_gateway(&grant.session)
                        || self.env.store().has_queued_revocations(&grant.session))
            };
            if grant.sealed.is_some()
                && grant.revocation.is_none()
                && grant.expires_ms.saturating_add(EXPIRED_GRACE_MS) <= now
                && !queued()
            {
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
        let mut paths = Vec::new();
        for incident in receipt::incidents(&sealed.entries) {
            let has = |nodes: &[String]| incident.credentials.iter().any(|c| nodes.contains(c));
            if !has(settled) || has(&open) {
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
    (!same).then(|| {
        format!(
            "{}: issued by {}, but backend {name} in {CONFIG_FILE} now names {}, which can neither revoke it nor show that it is dead. Point {name} back, or revoke it by hand where it was issued",
            grant.id,
            grant.issuer.as_deref().unwrap_or("another server"),
            server.as_deref().unwrap_or("no server"),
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

/// Whether a revocation is finished, with or without proof, and recorded in the log.
fn settled(revocation: &Revocation) -> bool {
    revocation.settled()
}

/// When the credential's next probe is due, if it should be probed at all: its revocation is open,
/// and the backend accepted it or the credential has expired.
fn to_probe(grant: &Grant, now: u64) -> Option<u64> {
    let revocation = grant.revocation.as_ref()?;
    // An expired one whose secret is gone was closed before probing.
    (!revocation.closed() && (revocation.revoked.is_some() || grant.expires_ms <= now))
        .then_some(revocation.next_ms)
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

/// The wait before probe number `attempts + 1`: 250 ms, doubling, at most a minute.
fn backoff_ms(attempts: u32) -> u64 {
    (250u64 << attempts.saturating_sub(1).min(8)).min(60_000)
}

/// The revoker the hook uses: it runs a session's queued revocations within the configured
/// budget, and costs two `stat`s when there are none.
#[derive(Debug, Clone, Copy, Default)]
pub struct BrokerRevoker;

impl Revoker for BrokerRevoker {
    fn revoke(&self, env: &Env, session: &str) -> Option<String> {
        if !env.store().has_queued_revocations(session)
            && !Store::new(&env.state).has_pending(session)
        {
            return None;
        }
        match Broker::open(env) {
            Ok(Some(broker)) => {
                let budget = Duration::from_millis(broker.config.budget_ms());
                // Another broker process is already at work; the queue keeps until a later call.
                match broker.store.try_lock() {
                    Ok(Some(lock)) => broker
                        .cascade_locked(&lock, &GuardSession::new(env, session), budget)
                        .notice(),
                    Ok(None) => None,
                    Err(error) => Some(format!("sanitaire broker cannot revoke: {error}")),
                }
            }
            Ok(None) => Some(format!(
                "sanitaire broker: credentials are queued for revocation but {CONFIG_FILE} is missing, so nothing can revoke them. Restore it and run `sanitaire broker verify`."
            )),
            Err(error) => Some(format!("sanitaire broker cannot revoke: {error}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_doubles_to_a_minute() {
        assert_eq!(backoff_ms(1), 250);
        assert_eq!(backoff_ms(2), 500);
        assert_eq!(backoff_ms(5), 4000);
        assert_eq!(backoff_ms(20), 60_000);
    }
}
