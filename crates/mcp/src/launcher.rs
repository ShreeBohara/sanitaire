//! The launcher's policy: which session the server works for, the credentials it is started with
//! and when it gets fresh ones, and which calls reach it (ADR-0016, ADR-0024).

use std::{
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::{Duration, Instant},
};

use sanitaire_broker::{Broker, CascadeReport, IssueRequest, store::Grant};
use sanitaire_guard::{Env, engine::now_ms, ops};
use serde_json::Value;

use crate::{env, log, proxy::Policy, proxy::Verdict};

/// How long the launcher waits for the guard to confirm the session before starting the server
/// without broker credentials. `SessionStart` comes one to two seconds after the server starts.
pub const CONFIRM: Duration = Duration::from_secs(10);

/// How long a revocation the launcher starts may take.
const REVOKE_BUDGET: Duration = Duration::from_secs(10);

/// How long a clean session's call may be held up by revoking what it no longer uses: a credential
/// that was replaced, or an earlier session's. Hooks finish the rest.
const RETIRE_BUDGET: Duration = Duration::from_secs(1);

/// A credential is renewed when no call is in flight and less than this is left of it, or a
/// quarter of its life if that is less.
const RENEW_BEFORE_MS: u64 = 5 * 60_000;

/// With less than this left, or a quarter of its life, new calls wait for the ones in flight.
const URGENT_MS: u64 = 60_000;

/// How long before the expiry the calls in flight are given up on, or a twentieth of its life.
const MARGIN_MS: u64 = 10_000;

/// How long after a failed renewal the next is tried.
const RENEW_RETRY_MS: u64 = 10_000;

/// A credential to start the server with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialArg {
    /// Its name in `broker.toml`.
    pub credential: String,
    /// The variable the server reads it from.
    pub variable: String,
}

impl CredentialArg {
    /// Parses `NAME=VAR`.
    ///
    /// # Errors
    /// Fails if either part is missing.
    pub fn parse(text: &str) -> Result<Self, String> {
        let (credential, variable) = text
            .split_once('=')
            .filter(|(credential, variable)| !credential.is_empty() && !variable.is_empty())
            .ok_or_else(|| {
                format!("--credential {text:?}: write NAME=VAR, e.g. shop-push=GITHUB_TOKEN")
            })?;
        env::check_name(variable)?;
        Ok(Self {
            credential: credential.to_owned(),
            variable: variable.to_owned(),
        })
    }
}

/// The two sources that must agree on the session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attribution {
    /// `CLAUDE_CODE_SESSION_ID` as the launcher received it.
    pub claimed: Option<String>,
    /// The process that started the launcher: Claude Code, when it starts MCP servers.
    pub parent: Option<u32>,
}

impl Attribution {
    /// This process's.
    #[must_use]
    pub fn from_process() -> Self {
        Self {
            claimed: std::env::var("CLAUDE_CODE_SESSION_ID")
                .ok()
                .filter(|session| !session.is_empty()),
            #[cfg(unix)]
            parent: Some(std::os::unix::process::parent_id()),
            #[cfg(not(unix))]
            parent: None,
        }
    }

    /// The session the guard last saw the parent process start.
    #[must_use]
    pub fn recorded(&self, guard: &Env) -> Option<String> {
        self.parent
            .and_then(|parent| guard.store().claude_session(parent))
    }

    /// Waits up to `timeout` for the guard's record to name the claimed session.
    ///
    /// # Errors
    /// Fails with why the session could not be confirmed.
    pub fn confirm(&self, guard: &Env, timeout: Duration) -> Result<String, String> {
        let claimed = self.claimed.as_ref().ok_or_else(|| {
            "CLAUDE_CODE_SESSION_ID is not set, so Claude Code did not start this server".to_owned()
        })?;
        if self.parent.is_none() {
            return Err("this platform cannot tell which process started the server".to_owned());
        }
        let deadline = Instant::now() + timeout;
        loop {
            if self.recorded(guard).as_ref() == Some(claimed) {
                return Ok(claimed.clone());
            }
            if Instant::now() >= deadline {
                return Err(format!(
                    "the guard never recorded session {claimed} for the Claude process that started this server: run the server's command directly from the MCP configuration, and install the guard (`sanitaire guard install`)"
                ));
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

/// What the current server was started with.
#[derive(Debug, Clone, Default)]
struct Held {
    /// The session its credentials were issued for.
    session: Option<String>,
    /// Their grants.
    grants: Vec<String>,
    /// Set when the launcher revoked them because the session was fenced, so a clean session can
    /// have fresh ones; not set when an operator revoked them.
    fenced_out: bool,
    /// Set once an operator is known to have revoked them, or those they were to replace. Then the
    /// session gets no fresh ones.
    stopped: bool,
}

/// Every credential the launcher was issued, so that whichever ends it, the client leaving or a
/// signal, revokes them.
pub struct Leaving {
    broker: Option<Arc<Broker>>,
    /// Held while they are revoked, so that this happens once.
    grants: Mutex<Vec<String>>,
    /// Held while credentials are issued.
    issuing: Mutex<()>,
}

/// A lock whose holder panicked still guards usable data here.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Leaving {
    fn new(broker: Option<Arc<Broker>>) -> Self {
        Self {
            broker,
            grants: Mutex::new(Vec::new()),
            issuing: Mutex::new(()),
        }
    }

    /// Revokes every credential issued so far. The requests are on record before the first network
    /// call, so if the launcher is killed meanwhile, the next hook of any session goes on.
    fn revoke_all(&self) {
        let mut grants = lock(&self.grants);
        let Some(broker) = &self.broker else { return };
        let live = unrevoked(broker, &grants);
        if live.is_empty() {
            return;
        }
        if let Some(error) = problems(&broker.withdraw(&live, REVOKE_BUDGET)) {
            log(&format!(
                "revoking the server's credentials went wrong ({error}): run `sanitaire broker verify`"
            ));
        }
        // One whose request failed is still ours to revoke.
        *grants = unrevoked(broker, &live);
    }

    /// [`Leaving::revoke_all`] when a signal ends the launcher: also waits for an issue under way,
    /// and lets no other start.
    pub fn on_signal(&self) {
        self.revoke_all();
        let issuing = lock(&self.issuing);
        self.revoke_all();
        std::mem::forget(issuing);
    }
}

impl std::fmt::Debug for Leaving {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Leaving").finish_non_exhaustive()
    }
}

/// Those of `ids` not known to be on their way out: one whose record is damaged or gone is among
/// them.
fn unrevoked(broker: &Broker, ids: &[String]) -> Vec<String> {
    ids.iter()
        .filter(|id| match broker.store().grant(id) {
            Ok(grant) => grant.is_none_or(|grant| grant.revocation.is_none()),
            Err(_) => true,
        })
        .cloned()
        .collect()
}

/// What went wrong in a revocation, if anything did.
fn problems(outcome: &Result<Vec<CascadeReport>, String>) -> Option<String> {
    let errors = match outcome {
        Ok(reports) => reports
            .iter()
            .flat_map(|report| report.errors.iter().map(String::as_str))
            .collect(),
        Err(error) => vec![error.as_str()],
    };
    (!errors.is_empty()).then(|| errors.join("; "))
}

/// The records of `ids`, or which one is damaged or gone.
fn read(broker: &Broker, ids: &[String]) -> Result<Vec<Grant>, String> {
    ids.iter()
        .map(|id| match broker.store().grant(id) {
            Ok(Some(grant)) => Ok(grant),
            Ok(None) => Err(format!("the broker has no record of {id} any more")),
            Err(error) => Err(format!("the broker cannot read {error}")),
        })
        .collect()
}

/// Whether the server's credentials are due for renewal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Renewal {
    /// Not yet, or not until the calls in flight are done.
    Later,
    /// Now.
    Now,
    /// Once the calls in flight are done, or this has passed.
    After(Duration),
}

/// Decides for one credential with `left` of its `life` to go, in milliseconds.
fn renewal(left: u64, life: u64, busy: bool) -> Renewal {
    let margin = MARGIN_MS.min(life / 20);
    if left <= margin {
        Renewal::Now
    } else if !busy {
        if left < RENEW_BEFORE_MS.min(life / 4) {
            Renewal::Now
        } else {
            Renewal::Later
        }
    } else if left < URGENT_MS.min(life / 4) {
        Renewal::After(Duration::from_millis(left - margin))
    } else {
        Renewal::Later
    }
}

/// The policy.
pub struct Launcher {
    guard: Env,
    broker: Option<Arc<Broker>>,
    name: String,
    credentials: Vec<CredentialArg>,
    base: Vec<(String, String)>,
    attribution: Attribution,
    confirm: Duration,
    held: Held,
    blocked: Option<String>,
    renew: bool,
    /// Why the last renewal failed, and when to try again.
    renewal_failed: Option<(String, u64)>,
    /// Grants the server no longer uses, or is about to stop using, still to be revoked.
    replaced: Vec<String>,
    /// Whether they are of a renewal that is not complete: until it is, revoking one of them is
    /// revoking what the server holds.
    renewing: bool,
    leaving: Arc<Leaving>,
}

impl std::fmt::Debug for Launcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Launcher")
            .field("name", &self.name)
            .field("credentials", &self.credentials)
            .finish_non_exhaustive()
    }
}

impl Launcher {
    /// A launcher for server `name`, which starts with `base` plus `credentials`.
    #[must_use]
    pub fn new(
        guard: Env,
        broker: Option<Broker>,
        name: String,
        credentials: Vec<CredentialArg>,
        base: Vec<(String, String)>,
        attribution: Attribution,
    ) -> Self {
        let broker = broker.map(Arc::new);
        Self {
            leaving: Arc::new(Leaving::new(broker.clone())),
            renew: true,
            renewal_failed: None,
            replaced: Vec::new(),
            renewing: false,
            guard,
            broker,
            name,
            credentials,
            base,
            attribution,
            confirm: CONFIRM,
            held: Held::default(),
            blocked: None,
        }
    }

    /// Waits this long for the session to be confirmed instead of [`CONFIRM`].
    #[must_use]
    pub fn confirming_for(mut self, confirm: Duration) -> Self {
        self.confirm = confirm;
        self
    }

    /// Whether to give the server fresh credentials before its own expire, which restarts it.
    #[must_use]
    pub fn renewing(mut self, renew: bool) -> Self {
        self.renew = renew;
        self
    }

    /// What revokes the server's credentials when a signal ends the launcher.
    #[must_use]
    pub fn leaving(&self) -> Arc<Leaving> {
        self.leaving.clone()
    }

    /// The grants the current server holds.
    #[must_use]
    pub fn grants(&self) -> &[String] {
        &self.held.grants
    }

    /// Issues every credential for `session`, revoking any already issued if one fails.
    fn issue_all(&mut self, session: &str) -> Result<Vec<(String, String)>, String> {
        let broker = self.broker.as_ref().ok_or_else(|| {
            format!(
                "{} has credentials to issue but there is no {}",
                self.name,
                sanitaire_broker::CONFIG_FILE
            )
        })?;
        let _issuing = lock(&self.leaving.issuing);
        let mut vars = self.base.clone();
        let mut grants = Vec::new();
        for argument in &self.credentials {
            match broker.issue(&IssueRequest {
                credential: argument.credential.clone(),
                session: session.to_owned(),
                holder: None,
                parent: None,
                delegation: None,
            }) {
                Ok(issued) => {
                    vars = env::with(vars, &argument.variable, &issued.secret);
                    lock(&self.leaving.grants).push(issued.grant.id.clone());
                    grants.push(issued.grant.id);
                }
                Err(error) => {
                    if !grants.is_empty() {
                        let _ = broker.withdraw(&grants, REVOKE_BUDGET);
                        self.replaced.extend(grants);
                    }
                    return Err(format!(
                        "sanitaire could not issue {} for {}: {error}",
                        argument.credential, self.name
                    ));
                }
            }
        }
        self.held = Held {
            session: Some(session.to_owned()),
            grants,
            fenced_out: false,
            stopped: false,
        };
        self.renewing = false;
        self.blocked = None;
        Ok(vars)
    }

    /// Grants of the current server that are still live.
    fn live_grants(&self) -> Vec<String> {
        let Some(broker) = &self.broker else {
            return Vec::new();
        };
        unrevoked(broker, &self.held.grants)
    }

    /// Every grant a fence must end: the current server's, and those it was to stop using.
    fn outstanding(&self) -> Vec<String> {
        let Some(broker) = &self.broker else {
            return Vec::new();
        };
        let mut live = self.live_grants();
        live.extend(unrevoked(broker, &self.replaced));
        live
    }

    /// Refuses, and revokes what is held, if `session` is fenced or that cannot be told.
    fn refuse_fenced(&mut self, session: &str) -> Option<Verdict> {
        let why = match ops::fenced(&self.guard, session) {
            Ok(None) => return None,
            Ok(Some(why)) => why,
            Err(error) => return Some(Verdict::Refuse(format!("sanitaire: {error}"))),
        };
        let outcome = if self.held.grants.is_empty() {
            " are not issued".to_owned()
        } else {
            let outcome = self.revoke_held(REVOKE_BUDGET);
            self.held.fenced_out = true;
            outcome
        };
        Some(Verdict::Refuse(format!(
            "sanitaire: {why}, so {}'s credentials{outcome}. Its calls are refused until the session is released: /clear, or `sanitaire guard release`.",
            self.name
        )))
    }

    /// Whether a credential minted for the session, but never handed out, was not proven dead. One
    /// that expired since was not either.
    fn refused_unproven(&self) -> bool {
        let (Some(broker), Some(session)) = (&self.broker, &self.held.session) else {
            return false;
        };
        let (grants, _) = broker.store().session_grants(session);
        grants
            .iter()
            .any(|grant| grant.failed.is_some() && !grant.verified())
    }

    /// Refuses, and revokes what is held, if an operator revoked what the server holds or, during a
    /// renewal, what it held before.
    fn refuse_stopped(&mut self, session: &str) -> Option<Verdict> {
        if !self.held.stopped {
            let broker = self.broker.as_ref()?;
            let mut ids = self.held.grants.clone();
            if self.renewing {
                ids.extend(self.replaced.iter().cloned());
            }
            // Looked at before the log, which has a request first: once all of these are requested, the
            // log says for good who asked first.
            let requested = unrevoked(broker, &self.replaced).is_empty();
            match broker.operator_revoked(session, &ids) {
                Ok(false) => {
                    self.renewing &= !requested;
                    return None;
                }
                Ok(true) => self.held.stopped = true,
                Err(error) => return Some(Verdict::Refuse(format!("sanitaire: {error}"))),
            }
        }
        if !self.outstanding().is_empty() {
            let outcome = self.revoke_held(RETIRE_BUDGET);
            let when = if self.renewing {
                " while it was being replaced"
            } else {
                ""
            };
            log(&format!(
                "an operator revoked a credential of {}{when}, so the server's credentials{outcome}",
                self.name
            ));
        }
        Some(Verdict::Refuse(format!(
            "sanitaire: {}'s credentials were revoked while the session stayed clean, by an operator; start a new session for fresh ones.",
            self.name
        )))
    }

    /// The records of what the current server holds, or which one is damaged or gone.
    fn records(&self) -> Result<Vec<Grant>, String> {
        self.broker
            .as_ref()
            .map_or(Ok(Vec::new()), |broker| read(broker, &self.held.grants))
    }

    /// Whether `grants`, what the server holds, should be renewed before the next call. One that
    /// does not expire never is.
    fn due(&self, grants: &[Grant], busy: bool) -> Renewal {
        let now = now_ms();
        grants
            .iter()
            .filter_map(|grant| {
                let expires = grant.expiry()?;
                let left = expires.saturating_sub(now);
                Some((left, expires.saturating_sub(grant.issued_ms)))
            })
            .min()
            .map_or(Renewal::Later, |(left, life)| {
                if self.renew {
                    renewal(left, life, busy)
                } else if left == 0 {
                    Renewal::Now
                } else {
                    Renewal::Later
                }
            })
    }

    /// Issues fresh credentials to a clean session and has the server restarted with them. The old
    /// ones are revoked once it has been. If issuing fails, the server keeps the old ones for as
    /// long as they last.
    fn renew(&mut self, session: &str, held: &[Grant]) -> Verdict {
        if !self.renew {
            return Verdict::Refuse(format!(
                "sanitaire: {}'s credentials have expired, and it runs with --no-renew: reconnect it (/mcp) for fresh ones.",
                self.name
            ));
        }
        let now = now_ms();
        let why = match self.renewal_failed.take() {
            Some((why, retry_ms)) if now < retry_ms => {
                self.renewal_failed = Some((why.clone(), retry_ms));
                why
            }
            _ => {
                let old = self.held.grants.clone();
                match self.issue_all(session) {
                    Ok(vars) => {
                        // One left over from an earlier renewal that somebody has revoked since is
                        // no part of this one.
                        if let Some(broker) = &self.broker {
                            self.replaced = unrevoked(broker, &self.replaced);
                        }
                        self.replaced.extend(old);
                        self.renewing = true;
                        // If the log cannot be read, the next call asks again. The server must get
                        // these first: they count as what it holds from here on.
                        if let Some(refusal) = self.refuse_stopped(session)
                            && self.held.stopped
                        {
                            return refusal;
                        }
                        log(&format!(
                            "{}'s credentials are about to expire: restarting it with fresh ones",
                            self.name
                        ));
                        return Verdict::Restart(vars);
                    }
                    Err(why) => {
                        log(&why);
                        self.renewal_failed = Some((why.clone(), now + RENEW_RETRY_MS));
                        why
                    }
                }
            }
        };
        // The gate may be what refused: an agent can be exposed after `check` looked.
        if let Some(refusal) = self.refuse_fenced(session) {
            return refusal;
        }
        let expired = held
            .iter()
            .filter_map(Grant::expiry)
            .any(|expires| expires <= now);
        if expired {
            Verdict::Refuse(format!(
                "sanitaire: {}'s credentials have expired and could not be renewed: {why}.",
                self.name
            ))
        } else {
            Verdict::Forward
        }
    }

    /// Revokes every grant not yet on its way out; says how it went, to follow "credentials".
    fn revoke_held(&mut self, budget: Duration) -> String {
        let live = self.outstanding();
        let Some(broker) = &self.broker else {
            return String::new();
        };
        if live.is_empty() {
            let dead = self
                .records()
                .is_ok_and(|grants| grants.iter().all(Grant::verified))
                && !self.refused_unproven();
            return if dead {
                " were revoked (they had been revoked already)"
            } else {
                " were to be revoked already, but that is not proven: see `sanitaire broker status`"
            }
            .to_owned();
        }
        let result = broker.withdraw(&live, budget);
        let failed = problems(&result);
        let Ok(reports) = result else {
            return format!(
                " could not be revoked ({}) and may still work: see `sanitaire broker status`",
                failed.unwrap_or_default()
            );
        };
        let failed = failed.map(|error| {
            format!("; revoking them went wrong ({error}): run `sanitaire broker verify`")
        });
        let verified: usize = reports.iter().map(|report| report.verified.len()).sum();
        let pending: usize = reports.iter().map(|report| report.pending.len()).sum();
        // Ended, but not shown dead: expired first, or impossible to revoke.
        let unproven: usize = reports
            .iter()
            .map(|report| report.expired.len() + report.rotate.len())
            .sum();
        // Those it could not even request count as not dead yet.
        let missed = unrevoked(broker, &live).len();
        format!(
            " were revoked{}{}",
            outcome(verified, pending + missed, unproven),
            failed.unwrap_or_default()
        )
    }
}

/// Who goes on with revoking replaced credentials, if `unrequested` are those whose revocation could
/// not even be requested. Hooks know nothing of these.
fn goes_on(unrequested: &[String]) -> &'static str {
    if unrequested.is_empty() {
        "Later hook calls go on with it"
    } else {
        "The launcher tries again when it leaves"
    }
}

/// How a revocation went, to follow "were revoked".
fn outcome(verified: usize, pending: usize, unproven: usize) -> String {
    if verified > 0 && pending == 0 && unproven == 0 {
        return format!(" and a probe showed each of the {verified} dead");
    }
    let mut parts = vec![format!("{verified} proven dead")];
    if pending > 0 {
        parts.push(format!("{pending} not yet"));
    }
    if unproven > 0 {
        parts.push(format!(
            "{unproven} closed without proof (see `sanitaire broker status`)"
        ));
    }
    format!(": {}", parts.join(", "))
}

impl Policy for Launcher {
    fn first_environment(&mut self) -> Vec<(String, String)> {
        if self.credentials.is_empty() {
            return self.base.clone();
        }
        let session = match self.attribution.confirm(&self.guard, self.confirm) {
            Ok(session) => session,
            Err(why) => {
                let message = format!("{} runs without its credentials: {why}", self.name);
                log(&message);
                self.blocked = Some(format!("sanitaire: {message}."));
                return self.base.clone();
            }
        };
        match self.issue_all(&session) {
            Ok(vars) => vars,
            Err(why) => {
                log(&why);
                self.blocked = Some(format!("{why}."));
                self.base.clone()
            }
        }
    }

    fn tick(&mut self) {
        // Things change while nothing is asked of the server: a subagent the fence did not reach
        // is exposed, or Claude Code moves on to another session. Revoke without waiting for a
        // request, judging the session the way `check` does, and failing closed.
        if self.credentials.is_empty() || self.outstanding().is_empty() {
            return;
        }
        let current = self
            .attribution
            .recorded(&self.guard)
            .or_else(|| self.held.session.clone());
        let why = match current {
            None => Some("nothing says which session the server works for".to_owned()),
            Some(current) if self.held.session.as_deref() != Some(current.as_str()) => {
                Some(format!(
                    "Claude Code moved on to session {current}, which the credentials were not issued for"
                ))
            }
            Some(current) => match ops::fenced(&self.guard, &current) {
                Ok(None) => None,
                Ok(Some(why)) => Some(why),
                Err(error) => Some(format!("the session's record cannot be read ({error})")),
            },
        };
        if let Some(why) = why {
            let outcome = self.revoke_held(REVOKE_BUDGET);
            // Said once, though what could not be requested is tried again at every tick.
            if !std::mem::replace(&mut self.held.fenced_out, true) {
                log(&format!("{why}, so {}'s credentials{outcome}", self.name));
            }
        }
    }

    fn check(&mut self, _message: &Value, busy: bool) -> Verdict {
        if self.credentials.is_empty() {
            return Verdict::Forward;
        }
        // The guard's record says which session the Claude process is running now: after
        // `/clear` it is a new one.
        let Some(current) = self
            .attribution
            .recorded(&self.guard)
            .or_else(|| self.held.session.clone())
        else {
            return Verdict::Refuse(self.blocked.clone().unwrap_or_else(|| {
                format!(
                    "sanitaire: cannot tell which session {} works for",
                    self.name
                )
            }));
        };
        match self.refuse_fenced(&current) {
            Some(refusal) => refusal,
            None => {
                let same_session = self.held.session.as_deref() == Some(current.as_str());
                if same_session && !self.held.grants.is_empty() {
                    if (self.held.stopped || self.renewing)
                        && !self.held.fenced_out
                        && let Some(refusal) = self.refuse_stopped(&current)
                    {
                        return refusal;
                    }
                    match self.records() {
                        Ok(held) if held.iter().all(|grant| grant.revocation.is_none()) => {
                            let verdict = match self.due(&held, busy) {
                                Renewal::Later => Verdict::Forward,
                                Renewal::After(limit) => Verdict::Wait(limit),
                                Renewal::Now => self.renew(&current, &held),
                            };
                            // A renewal that failed took time, in which they may have been revoked.
                            let revoked = verdict == Verdict::Forward
                                && self.records().is_ok_and(|held| {
                                    held.iter().any(|grant| grant.revocation.is_some())
                                });
                            if !revoked {
                                return verdict;
                            }
                            if let Some(refusal) = self.refuse_stopped(&current) {
                                return refusal;
                            }
                        }
                        // After a fence they are replaced below, whatever became of them.
                        _ if self.held.fenced_out => {}
                        // The session may have been fenced and released between two looks at it.
                        Ok(_) => {
                            if let Some(refusal) = self.refuse_stopped(&current) {
                                return refusal;
                            }
                        }
                        Err(why) => {
                            return Verdict::Refuse(format!(
                                "sanitaire: {why}, so nothing shows whether {}'s credentials were revoked or have expired. Restore the file, or reconnect the server (/mcp) for fresh ones; the old ones may work until they expire.",
                                self.name
                            ));
                        }
                    }
                }
                // A session that is clean again, a new session, or a first issue that failed:
                // revoke what the server still holds, and restart it with fresh credentials.
                if !self.outstanding().is_empty() {
                    let _ = self.revoke_held(RETIRE_BUDGET);
                }
                let left = self.outstanding();
                match self.issue_all(&current) {
                    Ok(vars) => {
                        self.replaced = left;
                        log(&format!(
                            "restarting {} with credentials for session {current}",
                            self.name
                        ));
                        Verdict::Restart(vars)
                    }
                    Err(why) => {
                        log(&why);
                        self.blocked = Some(format!("{why}."));
                        Verdict::Refuse(format!("{why}."))
                    }
                }
            }
        }
    }

    fn restarted(&mut self, changed: Option<&str>) {
        if let Some(changed) = changed {
            log(&format!(
                "{} is not the server it was before the restart: {changed}. Claude Code goes by what the first one said; reconnect the server (/mcp) if that matters",
                self.name
            ));
        }
        self.retire_replaced();
        // Now the log says who asked first for each: an operator, or the launcher just now.
        if self.renewing
            && !self.held.fenced_out
            && let Some(session) = self.held.session.clone()
            && self.refuse_stopped(&session).is_some()
            && !self.held.stopped
        {
            // The log could not be read. The next call asks it again, and is refused until it can.
            return;
        }
        self.renewing = false;
        // Those whose revocation could not even be requested are still to be revoked.
        if let Some(broker) = &self.broker {
            self.replaced = unrevoked(broker, &self.replaced);
        }
    }

    fn finish(&mut self) {
        // The server is going away; its credentials need not outlive it.
        self.leaving.revoke_all();
    }
}

impl Launcher {
    /// Revokes what the server no longer uses.
    fn retire_replaced(&mut self) {
        let Some(broker) = &self.broker else { return };
        let live = unrevoked(broker, &self.replaced);
        if live.is_empty() {
            return;
        }
        // Housekeeping: worth a word only if one is still open.
        let open = match broker.retire(&live, RETIRE_BUDGET) {
            Ok(reports) => reports
                .into_iter()
                .flat_map(|report| {
                    report
                        .pending
                        .into_iter()
                        .map(|(credential, why)| format!("{credential} ({why})"))
                        .chain(report.errors)
                })
                .collect::<Vec<_>>()
                .join(", "),
            Err(error) => error,
        };
        let unrequested = unrevoked(broker, &live);
        if !open.is_empty() {
            log(&format!(
                "revoking the credentials {} no longer uses is not finished: {open}. {}",
                self.name,
                goes_on(&unrequested)
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{Renewal, goes_on, outcome, renewal};

    #[test]
    fn a_credential_is_renewed_when_idle_and_late_only_when_busy() {
        const MINUTE: u64 = 60_000;
        let hour = 60 * MINUTE;
        for (left, life, busy, expected) in [
            (30 * MINUTE, hour, false, Renewal::Later),
            (4 * MINUTE, hour, false, Renewal::Now),
            (4 * MINUTE, hour, true, Renewal::Later),
            (50_000, hour, true, Renewal::After(Duration::from_secs(40))),
            (10_000, hour, true, Renewal::Now),
            (0, hour, true, Renewal::Now),
            // One that lives for two minutes is not renewed all the time.
            (100_000, 2 * MINUTE, false, Renewal::Later),
            (29_000, 2 * MINUTE, false, Renewal::Now),
        ] {
            assert_eq!(renewal(left, life, busy), expected, "{left} of {life}");
        }
    }

    #[test]
    fn hooks_are_named_only_for_what_they_know_of() {
        assert!(goes_on(&[]).contains("hook"));
        assert!(!goes_on(&["g-1".to_owned()]).contains("hook"));
    }

    #[test]
    fn only_credentials_a_probe_saw_dead_are_called_dead() {
        assert_eq!(outcome(2, 0, 0), " and a probe showed each of the 2 dead");
        for (verified, pending, unproven) in [(0, 0, 0), (1, 1, 0), (1, 0, 1), (0, 0, 1)] {
            let text = outcome(verified, pending, unproven);
            assert!(!text.contains("each of"), "{text}");
            assert!(text.contains(&format!("{verified} proven dead")), "{text}");
        }
    }
}
