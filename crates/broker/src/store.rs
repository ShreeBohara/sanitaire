//! The broker's state on disk, beside the guard's.
//!
//! ```text
//! $SANITAIRE_HOME/
//!   broker.toml                       the configuration
//!   broker/lock                       held while a revocation run changes grants
//!   broker/grants/<grant>.json        one per credential issued: what, to whom, how to revoke it
//!   broker/pending/<session>          present while a session has revocations not yet verified
//!   broker/receipts/<session>-<seq>.json   signed receipts
//! ```
//!
//! A grant file never holds a secret in the clear. The few a backend needs to revoke or probe are
//! sealed ([`crate::seal`]) and erased once the revocation is verified or the credential expires.

use std::{
    fs::{self, OpenOptions},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use sanitaire_guard::store::write_atomic;
use sanitaire_schema::ActorClaim;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// How long to wait for another broker process.
const LOCK_TIMEOUT: Duration = Duration::from_secs(10);

/// A credential the broker issued.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    /// Identifier, `g-` and 16 hex digits.
    pub id: String,
    /// The configured credential it was minted under.
    pub credential: String,
    /// The backend that minted it.
    pub backend: String,
    /// The backend's kind.
    pub kind: String,
    /// Its node in the holder's contact graph: `credential://broker/<credential>/<id>`.
    pub node: String,
    /// The grant it was derived from, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
    /// The Claude Code session of its holder.
    pub session: String,
    /// The agent holding it.
    pub holder: String,
    /// When it was issued, in milliseconds since the Unix epoch.
    pub issued_ms: u64,
    /// When it expires (`u64::MAX` for never).
    pub expires_ms: u64,
    /// What the backend needs to revoke and probe it, and its scope. Never a secret.
    pub handle: Value,
    /// The secret, sealed, while revocation may still need it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sealed: Option<String>,
    /// Whether the backend can revoke it.
    pub revocable: bool,
    /// The probe at issue, which must have seen it live.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline: Option<ProbeRecord>,
    /// Its revocation, once requested.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revocation: Option<Revocation>,
    /// The principal its holder acts for, from the holder's delegation (§5.5).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal: Option<String>,
    /// The holder's delegation chain as an RFC 8693 `act` claim, the holder outermost.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub act: Option<ActorClaim>,
}

/// One probe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProbeRecord {
    /// When it ran.
    pub at_ms: u64,
    /// What was tried.
    pub probe: String,
    /// What came back.
    pub observed: String,
    /// `live`, `dead` or `unclear`.
    pub sight: String,
}

/// A grant's revocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Revocation {
    /// When the broker first saw it requested.
    pub requested_ms: u64,
    /// Position in the request order, parents first.
    pub order: u64,
    /// When the backend accepted the revocation, and what it did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked: Option<(u64, String)>,
    /// The last error revoking it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Probes run since, newest last (at most a few are kept).
    #[serde(default)]
    pub probes: Vec<ProbeRecord>,
    /// How many probes ran in all.
    #[serde(default)]
    pub attempts: u32,
    /// When a probe first saw it dead.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_ms: Option<u64>,
    /// When the next probe is due.
    #[serde(default)]
    pub next_ms: u64,
    /// Set when the backend cannot revoke it: the user must rotate it.
    #[serde(default)]
    pub unrevocable: bool,
    /// Whether what settled it (the probe that saw it dead, or the note that it cannot be
    /// revoked) is in the holder's evidence log. Until then it stays queued.
    #[serde(default)]
    pub logged: bool,
}

impl Revocation {
    /// Whether it is finished: proven (or found unrevocable) and recorded in the holder's log.
    #[must_use]
    pub fn settled(&self) -> bool {
        self.logged && (self.verified_ms.is_some() || self.unrevocable)
    }
}

impl Grant {
    /// Whether it is revoked and a probe showed it dead.
    #[must_use]
    pub fn verified(&self) -> bool {
        self.revocation
            .as_ref()
            .is_some_and(|revocation| revocation.verified_ms.is_some())
    }

    /// Whether its revocation was requested and is still to be done or verified.
    #[must_use]
    pub fn pending(&self) -> bool {
        self.revocation
            .as_ref()
            .is_some_and(|revocation| revocation.verified_ms.is_none() && !revocation.unrevocable)
    }

    /// A word for its state at `now_ms`.
    #[must_use]
    pub fn status(&self, now_ms: u64) -> &'static str {
        match &self.revocation {
            Some(revocation) if revocation.verified_ms.is_some() => "revoked (verified)",
            Some(revocation) if revocation.unrevocable => "rotate it: cannot be revoked",
            Some(revocation) if revocation.revoked.is_some() => "revoked, not yet verified",
            Some(_) => "revocation requested",
            None if self.expires_ms <= now_ms => "expired",
            None => "live",
        }
    }

    /// The zombie window: from the request to the probe that saw it dead.
    #[must_use]
    pub fn zombie_ms(&self) -> Option<u64> {
        let revocation = self.revocation.as_ref()?;
        Some(
            revocation
                .verified_ms?
                .saturating_sub(revocation.requested_ms),
        )
    }
}

/// The broker's directory.
#[derive(Debug, Clone)]
pub struct Store {
    root: PathBuf,
}

/// The broker's lock, released on drop.
#[derive(Debug)]
pub struct Lock {
    _file: fs::File,
}

impl Store {
    /// The store under the state directory.
    #[must_use]
    pub fn new(state: &Path) -> Self {
        Self {
            root: state.join("broker"),
        }
    }

    /// Its directory.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    fn grant_path(&self, id: &str) -> Option<PathBuf> {
        let valid = id.len() == 18
            && id.starts_with("g-")
            && id[2..].chars().all(|c| c.is_ascii_hexdigit());
        valid.then(|| self.root.join("grants").join(format!("{id}.json")))
    }

    /// Takes the broker's lock if no other broker process holds it.
    ///
    /// # Errors
    /// Fails if the lock file cannot be opened.
    pub fn try_lock(&self) -> Result<Option<Lock>, String> {
        fs::create_dir_all(&self.root).map_err(|error| error.to_string())?;
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(self.root.join("lock"))
            .map_err(|error| error.to_string())?;
        match file.try_lock() {
            Ok(()) => Ok(Some(Lock { _file: file })),
            Err(fs::TryLockError::WouldBlock) => Ok(None),
            Err(fs::TryLockError::Error(error)) => Err(error.to_string()),
        }
    }

    /// Takes the broker's lock.
    ///
    /// # Errors
    /// Fails if another broker process holds it for too long.
    pub fn lock(&self) -> Result<Lock, String> {
        fs::create_dir_all(&self.root).map_err(|error| error.to_string())?;
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(self.root.join("lock"))
            .map_err(|error| error.to_string())?;
        let deadline = Instant::now() + LOCK_TIMEOUT;
        loop {
            match file.try_lock() {
                Ok(()) => return Ok(Lock { _file: file }),
                Err(fs::TryLockError::WouldBlock) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(fs::TryLockError::WouldBlock) => {
                    return Err("timed out waiting for the broker lock".to_owned());
                }
                Err(fs::TryLockError::Error(error)) => return Err(error.to_string()),
            }
        }
    }

    /// A grant, if the broker issued one with this identifier.
    ///
    /// # Errors
    /// Fails if the file exists but cannot be read.
    pub fn grant(&self, id: &str) -> Result<Option<Grant>, String> {
        let Some(path) = self.grant_path(id) else {
            return Ok(None);
        };
        match fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map(Some)
                .map_err(|error| format!("{}: {error}", path.display())),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(format!("{}: {error}", path.display())),
        }
    }

    /// The grant whose node is `node`, if the broker issued it.
    ///
    /// # Errors
    /// Fails if its file cannot be read.
    pub fn grant_for_node(&self, node: &str) -> Result<Option<Grant>, String> {
        let Some(id) = node.rsplit('/').next() else {
            return Ok(None);
        };
        Ok(self.grant(id)?.filter(|grant| grant.node == node))
    }

    /// Writes a grant atomically, private to the user.
    ///
    /// # Errors
    /// Fails if it cannot be written.
    pub fn save(&self, grant: &Grant) -> Result<(), String> {
        let path = self
            .grant_path(&grant.id)
            .ok_or_else(|| format!("invalid grant identifier {}", grant.id))?;
        let dir = self.root.join("grants");
        fs::create_dir_all(&dir).map_err(|error| error.to_string())?;
        restrict(&self.root);
        restrict(&dir);
        let text = serde_json::to_string_pretty(grant).map_err(|error| error.to_string())?;
        write_atomic(&path, text.as_bytes())?;
        restrict(&path);
        Ok(())
    }

    /// Every grant, oldest first.
    #[must_use]
    pub fn grants(&self) -> Vec<Grant> {
        let Ok(entries) = fs::read_dir(self.root.join("grants")) else {
            return Vec::new();
        };
        let mut grants: Vec<Grant> = entries
            .filter_map(Result::ok)
            .filter_map(|entry| fs::read(entry.path()).ok())
            .filter_map(|bytes| serde_json::from_slice(&bytes).ok())
            .collect();
        grants.sort_by(|a: &Grant, b| (a.issued_ms, &a.id).cmp(&(b.issued_ms, &b.id)));
        grants
    }

    /// A session's grants, oldest first.
    #[must_use]
    pub fn session_grants(&self, session: &str) -> Vec<Grant> {
        self.grants()
            .into_iter()
            .filter(|grant| grant.session == session)
            .collect()
    }

    fn pending_path(&self, session: &str) -> PathBuf {
        let safe: String = session
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' {
                    c
                } else {
                    '_'
                }
            })
            .take(128)
            .collect();
        self.root.join("pending").join(safe)
    }

    /// Whether a session has revocations still to be done or verified. One `stat`.
    #[must_use]
    pub fn has_pending(&self, session: &str) -> bool {
        self.pending_path(session).exists()
    }

    /// Marks or clears a session's pending revocations.
    ///
    /// # Errors
    /// Fails if the marker cannot be written or removed.
    pub fn set_pending(&self, session: &str, pending: bool) -> Result<(), String> {
        let path = self.pending_path(session);
        if pending {
            if let Some(dir) = path.parent() {
                fs::create_dir_all(dir).map_err(|error| error.to_string())?;
            }
            fs::write(&path, session).map_err(|error| error.to_string())
        } else {
            match fs::remove_file(&path) {
                Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                    Err(error.to_string())
                }
                _ => Ok(()),
            }
        }
    }

    /// Sessions with pending revocations.
    #[must_use]
    pub fn pending_sessions(&self) -> Vec<String> {
        fs::read_dir(self.root.join("pending"))
            .map(|entries| {
                entries
                    .filter_map(Result::ok)
                    .filter_map(|entry| fs::read_to_string(entry.path()).ok())
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Where a receipt over a session's log up to `seq` goes.
    #[must_use]
    pub fn receipt_path(&self, session: &str, seq: u64) -> PathBuf {
        let name = self
            .pending_path(session)
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default();
        self.root
            .join("receipts")
            .join(format!("{name}-{seq}.json"))
    }
}

/// Makes a path private to the user, where the platform has modes.
fn restrict(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = if path.is_dir() { 0o700 } else { 0o600 };
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode));
    }
    #[cfg(not(unix))]
    let _ = path;
}

/// A new grant identifier.
///
/// # Errors
/// Fails if no randomness is available.
pub fn new_grant_id() -> Result<String, String> {
    let mut bytes = [0u8; 8];
    getrandom::getrandom(&mut bytes).map_err(|error| error.to_string())?;
    Ok(format!("g-{}", hex::encode(bytes)))
}
