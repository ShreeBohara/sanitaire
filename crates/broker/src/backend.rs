//! Secret backends behind one trait: mint a narrowly scoped credential, revoke it with the
//! broker's own authority, and probe whether it still works.

pub mod env;
pub mod github;
pub mod openbao;

use std::{collections::BTreeMap, time::Instant};

use serde_json::Value;
use zeroize::Zeroizing;

use sanitaire_schema::ActorClaim;

use crate::config::{BackendConfig, CredentialConfig};

/// On whose behalf a credential is minted: its holder's delegation (§5.5).
#[derive(Debug, Clone, Copy)]
pub struct OnBehalf<'a> {
    /// The principal every actor in the chain acts for.
    pub principal: &'a str,
    /// The chain as an RFC 8693 `act` claim, the holder outermost.
    pub act: &'a ActorClaim,
}

/// What to mint.
#[derive(Debug, Clone)]
pub struct Scope<'a> {
    /// The grant's identifier, recorded with the credential where the backend allows.
    pub grant: &'a str,
    /// The configured credential.
    pub credential: &'a CredentialConfig,
    /// Lifetime in seconds, already capped by any parent's remaining lifetime.
    pub ttl_secs: u64,
    /// For a derived credential: the parent's handle, whose scope bounds the child's.
    pub parent: Option<&'a Value>,
    /// The holder's delegation, recorded with the credential where the backend allows.
    pub on_behalf: Option<OnBehalf<'a>>,
}

/// A minted credential.
pub struct Minted {
    /// The secret itself, handed to the tool runtime and never to the model.
    pub secret: Zeroizing<String>,
    /// What the backend needs to revoke and probe it later, without the secret where possible,
    /// and its effective scope. Never a secret.
    pub handle: Value,
    /// When it expires, in milliseconds since the Unix epoch (`u64::MAX` for never).
    pub expires_ms: u64,
}

impl std::fmt::Debug for Minted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Minted")
            .field("secret", &"<redacted>")
            .field("handle", &self.handle)
            .field("expires_ms", &self.expires_ms)
            .finish()
    }
}

/// A credential the broker issued, as a backend sees it.
#[derive(Debug, Clone, Copy)]
pub struct Held<'a> {
    /// Its handle.
    pub handle: &'a Value,
    /// Its secret, when the backend needs it and the broker kept it.
    pub secret: Option<&'a str>,
    /// When a request about it must have ended, if the caller cannot wait longer.
    pub deadline: Option<Instant>,
}

/// What a probe saw.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sight {
    /// The credential still works.
    Live,
    /// The credential no longer works: the API refused it, or the backend reports it revoked or
    /// unknown.
    Dead,
    /// The probe could not tell, e.g. a network error, a rate limit or a server error.
    Unclear,
}

/// A probe's outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Probe {
    /// What it saw.
    pub sight: Sight,
    /// What was tried, e.g. `POST https://bao:8200/v1/auth/token/lookup-accessor`.
    pub probe: String,
    /// What came back, e.g. `400 invalid accessor`.
    pub observed: String,
}

/// A secret backend.
pub trait Backend {
    /// The backend's kind, e.g. `openbao`.
    fn kind(&self) -> &'static str;

    /// Whether it can revoke what it mints. A credential from a backend that cannot is never
    /// reported as revoked: the user must rotate it.
    fn revocable(&self) -> bool {
        true
    }

    /// Whether revoking or probing needs the secret itself, so the broker must keep it.
    fn needs_secret(&self) -> bool;

    /// The server that issues its credentials, or `None` if none does. Only an answer from there
    /// shows anything about them.
    fn issuer(&self) -> Option<String>;

    /// Asks the server something it must grant: a request with the broker's own authority, sent the
    /// way probes are. A refusal counts as a dead credential only if this is granted too, or
    /// something that refuses everything, such as a proxy, would prove every revocation.
    ///
    /// # Errors
    /// Fails with what came back instead.
    fn control(&self, deadline: Option<Instant>) -> Result<(), String>;

    /// Mints a credential.
    ///
    /// # Errors
    /// Fails if the backend refuses, or would grant more than asked.
    fn mint(&self, scope: &Scope<'_>, now_ms: u64) -> Result<Minted, String>;

    /// Revokes a credential with the broker's own authority. Revoking one that is already
    /// revoked or expired succeeds, if its issuer says so. Returns what was done.
    ///
    /// # Errors
    /// Fails if the backend could not be reached or refused for another reason.
    fn revoke(&self, held: Held<'_>) -> Result<String, String>;

    /// Checks whether a credential still works. [`Sight::Dead`] is what the answer says; see
    /// [`confirmed_probe`] for whether it counts.
    fn probe(&self, held: Held<'_>) -> Probe;

    /// Checks the broker's own access to the backend, and says what it found.
    ///
    /// # Errors
    /// Fails with what is wrong.
    fn check(&self) -> Result<String, String>;
}

/// The latest time a log can hold exactly: canonical JSON (RFC 8785) writes numbers as doubles.
const LATEST_MS: u64 = (1 << 53) - 1;

/// When a credential that lasts `secs` from `now_ms` expires, or `u64::MAX` for never: also for one
/// that lasts longer than any date can say. Its issuer chooses the number, and by then the
/// credential works, so no number may keep it from being recorded.
#[must_use]
pub fn expiry_ms(now_ms: u64, secs: u64) -> u64 {
    secs.checked_mul(1000)
        .and_then(|ms| ms.checked_add(now_ms))
        .filter(|at| *at <= LATEST_MS)
        .unwrap_or(u64::MAX)
}

/// Probes a credential, and takes a refusal for what it says only if the server also grants
/// [`Backend::control`].
#[must_use]
pub fn confirmed_probe(backend: &dyn Backend, held: Held<'_>) -> Probe {
    let deadline = held.deadline;
    let mut probe = backend.probe(held);
    if probe.sight == Sight::Dead
        && let Err(error) = backend.control(deadline)
    {
        probe.sight = Sight::Unclear;
        probe.observed = format!("{}, but {error}", probe.observed);
    }
    probe
}

/// Builds the backend a configuration names.
///
/// # Errors
/// Fails if a key or token file cannot be read or is readable by other users.
pub fn build(config: &BackendConfig) -> Result<Box<dyn Backend>, String> {
    Ok(match config {
        BackendConfig::Openbao {
            address,
            token_file,
            role,
            ca_file,
            namespace,
        } => Box::new(openbao::OpenBao::new(
            address,
            &read_secret_file(token_file)?,
            role,
            ca_file.as_deref(),
            namespace.clone(),
        )?),
        BackendConfig::GithubApp {
            app_id,
            installation_id,
            private_key_file,
            api,
        } => Box::new(github::GitHubApp::new(
            app_id,
            *installation_id,
            read_secret_file(private_key_file)?.as_bytes(),
            api,
        )?),
        BackendConfig::Env {} => Box::new(env::Env),
    })
}

/// Reads a file holding the broker's own authority, refusing one that other users can read, as
/// ssh does for private keys.
fn read_secret_file(path: &std::path::Path) -> Result<Zeroizing<String>, String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path)
            .map_err(|error| format!("{}: {error}", path.display()))?
            .permissions()
            .mode();
        if mode & 0o077 != 0 {
            return Err(format!(
                "{} is readable by other users (mode {:o}); run chmod 600 on it",
                path.display(),
                mode & 0o777
            ));
        }
    }
    std::fs::read_to_string(path)
        .map(|text| Zeroizing::new(text.trim().to_owned()))
        .map_err(|error| format!("{}: {error}", path.display()))
}

/// Whether `child` asks for no more than `parent` allows: each permission at most the parent's
/// level, and only repositories the parent has.
#[must_use]
pub fn within(
    child: &BTreeMap<String, String>,
    parent: &BTreeMap<String, String>,
) -> Option<String> {
    let rank = |level: &str| match level {
        "read" => 1,
        "write" => 2,
        "admin" => 3,
        _ => 0,
    };
    child.iter().find_map(|(permission, level)| {
        let allowed = parent.get(permission).map_or(0, |parent| rank(parent));
        (rank(level) > allowed).then(|| {
            format!(
                "{permission} = {level} exceeds the parent's {}",
                parent.get(permission).map_or("none", String::as_str)
            )
        })
    })
}
