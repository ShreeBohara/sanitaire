//! The launcher's policy: which session the server works for, the credentials it is started with,
//! and which calls reach it (ADR-0016).

use std::time::{Duration, Instant};

use sanitaire_broker::{Broker, IssueRequest};
use sanitaire_guard::{Env, ops};
use serde_json::Value;

use crate::{env, proxy::Policy, proxy::Verdict};

/// How long the launcher waits for the guard to confirm the session before starting the server
/// without broker credentials. `SessionStart` comes one to two seconds after the server starts.
pub const CONFIRM: Duration = Duration::from_secs(10);

/// How long a revocation the launcher starts may take.
const REVOKE_BUDGET: Duration = Duration::from_secs(10);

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
}

/// The policy.
pub struct Launcher {
    guard: Env,
    broker: Option<Broker>,
    name: String,
    credentials: Vec<CredentialArg>,
    base: Vec<(String, String)>,
    attribution: Attribution,
    confirm: Duration,
    held: Held,
    blocked: Option<String>,
}

impl std::fmt::Debug for Launcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Launcher")
            .field("name", &self.name)
            .field("credentials", &self.credentials)
            .finish_non_exhaustive()
    }
}

fn log(message: &str) {
    eprintln!("sanitaire mcp: {message}");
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
        Self {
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
                    grants.push(issued.grant.id);
                }
                Err(error) => {
                    if !grants.is_empty() {
                        let _ = broker.revoke(&grants, REVOKE_BUDGET);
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
        };
        self.blocked = None;
        Ok(vars)
    }

    /// Grants of the current server that are still live.
    fn live_grants(&self) -> Vec<String> {
        let Some(broker) = &self.broker else {
            return Vec::new();
        };
        self.held
            .grants
            .iter()
            .filter(|id| {
                broker
                    .store()
                    .grant(id)
                    .ok()
                    .flatten()
                    .is_some_and(|grant| grant.revocation.is_none())
            })
            .cloned()
            .collect()
    }

    /// Revokes the current server's live grants; says how it went.
    fn revoke_held(&mut self) -> String {
        let live = self.live_grants();
        let Some(broker) = &self.broker else {
            return String::new();
        };
        if live.is_empty() {
            return " (they had been revoked already)".to_owned();
        }
        match broker.revoke(&live, REVOKE_BUDGET) {
            Ok(reports) => {
                let verified: usize = reports.iter().map(|report| report.verified.len()).sum();
                let pending: usize = reports.iter().map(|report| report.pending.len()).sum();
                // Ended, but not shown dead: expired first, or impossible to revoke.
                let unproven: usize = reports
                    .iter()
                    .map(|report| report.expired.len() + report.rotate.len())
                    .sum();
                outcome(verified, pending, unproven)
            }
            Err(error) => {
                format!("; revoking them failed ({error}): run `sanitaire broker verify`")
            }
        }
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
        if self.credentials.is_empty() || self.held.fenced_out || self.live_grants().is_empty() {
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
            let outcome = self.revoke_held();
            self.held.fenced_out = true;
            log(&format!(
                "{why}, so {}'s credentials were revoked{outcome}",
                self.name
            ));
        }
    }

    fn check(&mut self, _message: &Value) -> Verdict {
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
        match ops::fenced(&self.guard, &current) {
            Err(error) => Verdict::Refuse(format!("sanitaire: {error}")),
            Ok(Some(why)) => {
                let outcome = if self.held.grants.is_empty() {
                    String::new()
                } else {
                    let outcome = self.revoke_held();
                    self.held.fenced_out = true;
                    outcome
                };
                Verdict::Refuse(format!(
                    "sanitaire: {why}, so {}'s credentials were revoked{outcome}. Its calls are refused until the session is released: /clear, or `sanitaire guard release`.",
                    self.name
                ))
            }
            Ok(None) => {
                let same_session = self.held.session.as_deref() == Some(current.as_str());
                let live = self.live_grants();
                if same_session
                    && !self.held.grants.is_empty()
                    && live.len() == self.held.grants.len()
                {
                    return Verdict::Forward;
                }
                if same_session && !self.held.grants.is_empty() && !self.held.fenced_out {
                    return Verdict::Refuse(format!(
                        "sanitaire: {}'s credentials were revoked while the session stayed clean, by an operator; start a new session for fresh ones.",
                        self.name
                    ));
                }
                // A session that is clean again, a new session, or a first issue that failed:
                // revoke what the server still holds, and restart it with fresh credentials.
                if !live.is_empty() {
                    let _ = self.revoke_held();
                }
                match self.issue_all(&current) {
                    Ok(vars) => {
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

    fn finish(&mut self) {
        // The server is going away; its credentials need not outlive it.
        if !self.live_grants().is_empty() {
            let _ = self.revoke_held();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::outcome;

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
