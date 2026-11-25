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
//! evidence log, and a receipt that verifies offline is written. See ADR-0015 and
//! `docs/authority.md`.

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
    /// Credentials newly verified revoked, with their zombie windows in milliseconds.
    pub verified: Vec<(String, u64)>,
    /// Credentials still to be revoked or verified, and why.
    pub pending: Vec<(String, String)>,
    /// Credentials still seen live after many probes.
    pub zombies: Vec<String>,
    /// Credentials that cannot be revoked: the user must rotate them.
    pub rotate: Vec<String>,
    /// What went wrong along the way.
    pub errors: Vec<String>,
    /// The receipt written, once nothing is pending.
    pub receipt: Option<PathBuf>,
}

impl CascadeReport {
    /// Whether the run had anything to do.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.verified.is_empty()
            && self.pending.is_empty()
            && self.rotate.is_empty()
            && self.errors.is_empty()
            && self.receipt.is_none()
    }

    /// A one-paragraph notice for the user, or `None` when there is nothing to say.
    #[must_use]
    pub fn notice(&self) -> Option<String> {
        if self.is_empty() {
            return None;
        }
        let mut parts = Vec::new();
        if !self.verified.is_empty() {
            let slowest = self.verified.iter().map(|(_, ms)| *ms).max().unwrap_or(0);
            parts.push(format!(
                "revoked {} credential{} this session held, and a probe showed each one dead (slowest within {:.1} s of the request)",
                self.verified.len(),
                if self.verified.len() == 1 { "" } else { "s" },
                slowest as f64 / 1000.0
            ));
        }
        if !self.pending.is_empty() {
            parts.push(format!(
                "{} revocation{} not verified yet; retrying on later calls (`sanitaire broker verify`)",
                self.pending.len(),
                if self.pending.len() == 1 { " is" } else { "s are" }
            ));
        }
        if !self.zombies.is_empty() {
            parts.push(format!(
                "still working after revocation, rotate what minted them: {}",
                self.zombies.join(", ")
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
        if let Some(receipt) = &self.receipt {
            parts.push(format!("receipt: {}", receipt.display()));
        }
        Some(format!("sanitaire broker {}.", parts.join("; ")))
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

    /// Carries out the queued and pending revocations of every session that has any.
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
        sessions
            .iter()
            .map(|session| self.cascade(session, budget))
            .filter(|report| !report.is_empty())
            .collect()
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
    /// evidence log and, once nothing is pending, writes a receipt. Waits for another broker
    /// process that is already at work.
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

    fn cascade_locked(&self, _lock: &Lock, ledger: &dyn Ledger, budget: Duration) -> CascadeReport {
        let session = ledger.id();
        let deadline = Instant::now() + budget;
        let mut report = CascadeReport {
            session: session.to_owned(),
            ..CascadeReport::default()
        };
        self.erase_expired_secrets(&mut report);
        let queued = match ledger.queued_revocations() {
            Ok(queued) => queued,
            Err(error) => {
                report.errors.push(error);
                Vec::new()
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
        for node in &queued {
            if let Some(grant) = grants.iter_mut().find(|grant| &grant.node == node)
                && grant.revocation.is_none()
            {
                grant.revocation = Some(Revocation {
                    requested_ms: now_ms(),
                    order: next_order,
                    revoked: None,
                    error: None,
                    probes: Vec::new(),
                    attempts: 0,
                    verified_ms: None,
                    next_ms: 0,
                    unrevocable: false,
                    logged: false,
                });
                next_order += 1;
                self.persist(grant, &mut report);
            }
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
            if revocation.revoked.is_some()
                || revocation.unrevocable
                || revocation.verified_ms.is_some()
            {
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
            if !backend.revocable() {
                if let Some(revocation) = grant.revocation.as_mut() {
                    revocation.unrevocable = true;
                }
                self.persist(grant, &mut report);
                continue;
            }
            if backend.needs_secret() && grant.sealed.is_none() && grant.expires_ms <= now_ms() {
                settle_by_expiry(grant, now_ms());
                report
                    .verified
                    .push((grant.node.clone(), grant.zombie_ms().unwrap_or(0)));
                self.persist(grant, &mut report);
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

        // Probe until each revoked credential is seen dead, or the budget runs out.
        loop {
            let now = now_ms();
            let due: Vec<usize> = work
                .iter()
                .copied()
                .filter(|&index| {
                    grants[index].revocation.as_ref().is_some_and(|revocation| {
                        revocation.revoked.is_some()
                            && revocation.verified_ms.is_none()
                            && revocation.next_ms <= now
                    })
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
                        report.errors.push(error);
                        continue;
                    }
                };
                let secret = open_secret(self, &mut sealer, grant, backend.needs_secret())
                    .ok()
                    .flatten();
                let probe = backend.probe(Held {
                    handle: &grant.handle,
                    secret: secret.as_deref().map(String::as_str),
                });
                let at = now_ms();
                let dead = probe.sight == Sight::Dead;
                if !dead {
                    attempts.push(ops::Probe {
                        credential: grant.node.clone(),
                        probe: probe.probe.clone(),
                        observed: probe.observed.clone(),
                        verified: false,
                    });
                }
                if let Some(revocation) = grant.revocation.as_mut() {
                    revocation.attempts += 1;
                    revocation.probes.push(record(&probe, at));
                    if revocation.probes.len() > PROBES_KEPT {
                        revocation.probes.remove(0);
                    }
                    if dead {
                        revocation.verified_ms = Some(at);
                    } else {
                        revocation.next_ms = at + backoff_ms(revocation.attempts);
                    }
                }
                if dead {
                    // Proven dead: nothing needs the secret any more.
                    grant.sealed = None;
                    report
                        .verified
                        .push((grant.node.clone(), grant.zombie_ms().unwrap_or(0)));
                }
                self.persist(grant, &mut report);
            }
            let waiting: Vec<u64> = work
                .iter()
                .filter_map(|&index| {
                    grants[index].revocation.as_ref().and_then(|revocation| {
                        (revocation.revoked.is_some() && revocation.verified_ms.is_none())
                            .then_some(revocation.next_ms)
                    })
                })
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
        // revocation leaves the queue only once its proof is in the log.
        let mut to_log = attempts;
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
                    });
                    settling.push(index);
                }
            } else if revocation.unrevocable {
                to_log.push(ops::Probe {
                    credential: grant.node.clone(),
                    probe: "none: a static secret cannot be revoked or probed".to_owned(),
                    observed: "rotate it at its issuer".to_owned(),
                    verified: false,
                });
                settling.push(index);
            }
        }
        let mut settled_now = 0;
        match ledger.record_probes(&to_log) {
            Ok(()) => {
                settled_now = settling.len();
                for index in settling {
                    let grant = &mut grants[index];
                    if let Some(revocation) = grant.revocation.as_mut() {
                        revocation.logged = true;
                        if revocation.unrevocable {
                            report.rotate.push(grant.node.clone());
                        }
                    }
                    self.persist(grant, &mut report);
                }
            }
            Err(error) => report
                .errors
                .push(format!("recording the probes failed: {error}")),
        }

        for &index in &work {
            let grant = &grants[index];
            let Some(revocation) = &grant.revocation else {
                continue;
            };
            if settled(revocation) {
                continue;
            }
            let why = if revocation.verified_ms.is_some() || revocation.unrevocable {
                "settled, but not yet recorded in the session's log".to_owned()
            } else {
                revocation.error.clone().unwrap_or_else(|| {
                    revocation.probes.last().map_or_else(
                        || "not revoked yet".to_owned(),
                        |probe| format!("last probe: {} → {}", probe.probe, probe.observed),
                    )
                })
            };
            if revocation.attempts >= ZOMBIE_ATTEMPTS
                && revocation
                    .probes
                    .last()
                    .is_some_and(|probe| probe.sight == "live")
            {
                report.zombies.push(grant.node.clone());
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
        if report.pending.is_empty() && settled_now > 0 && report.errors.is_empty() {
            match self.write_receipt_in(ledger) {
                Ok(path) => report.receipt = Some(path),
                Err(error) => report
                    .errors
                    .push(format!("writing the receipt failed: {error}")),
            }
        }
        report
    }

    /// Erases the kept secrets of credentials that have expired: nothing can use them, and a
    /// later revocation is settled by the expiry.
    fn erase_expired_secrets(&self, report: &mut CascadeReport) {
        let now = now_ms();
        for mut grant in self.store.grants() {
            if grant.sealed.is_some() && grant.expires_ms <= now {
                grant.sealed = None;
                self.persist(&grant, report);
            }
        }
    }

    /// Seals a session's log and writes a receipt over it.
    ///
    /// # Errors
    /// Fails if the log cannot be sealed or the receipt written.
    pub fn write_receipt(&self, session: &str) -> Result<PathBuf, String> {
        if ledger::is_gateway(session) {
            return Err(gateway_owned(session));
        }
        self.write_receipt_in(&GuardSession::new(&self.env, session))
    }

    /// [`Broker::write_receipt`] for any ledger, such as a gateway's.
    ///
    /// # Errors
    /// Fails if the log cannot be sealed or the receipt written.
    pub fn write_receipt_in(&self, ledger: &dyn Ledger) -> Result<PathBuf, String> {
        let sealed = ledger.seal_log()?;
        let seq = sealed.checkpoint.seq;
        let bundle = receipt::build_for(ledger.id(), sealed, ledger.patient_zero());
        let path = self.store.receipt_path(ledger.id(), seq);
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|error| error.to_string())?;
        }
        let text = serde_json::to_string_pretty(&bundle).map_err(|error| error.to_string())?;
        sanitaire_guard::store::write_atomic(&path, text.as_bytes())?;
        Ok(path)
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

/// Whether a revocation is finished: proven (or found unrevocable) and recorded in the log.
fn settled(revocation: &Revocation) -> bool {
    revocation.settled()
}

/// Settles the revocation of a credential whose secret was erased after it expired: the backend
/// stops honoring it at the expiry it set, so there is nothing left to revoke or probe.
fn settle_by_expiry(grant: &mut Grant, now: u64) {
    let minutes = now.saturating_sub(grant.expires_ms) / 60_000;
    if let Some(revocation) = grant.revocation.as_mut() {
        revocation.revoked = Some((
            now,
            "expired before its revocation was requested".to_owned(),
        ));
        revocation.error = None;
        revocation.verified_ms = Some(now);
        revocation.probes.push(ProbeRecord {
            at_ms: now,
            probe: format!(
                "none: it expired {minutes} min before this revocation and its secret was erased"
            ),
            observed: "the backend stops honoring it at the expiry it set".to_owned(),
            sight: "dead".to_owned(),
        });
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
