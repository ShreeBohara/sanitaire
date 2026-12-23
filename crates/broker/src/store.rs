//! The broker's state on disk, beside the guard's.
//!
//! ```text
//! $SANITAIRE_HOME/
//!   broker.toml                       the configuration
//!   broker/lock                       held while a revocation run changes grants
//!   broker/grants/<grant>.json        one per credential issued: what, to whom, how to revoke it
//!   broker/pending/<session>          present while a session has revocations not yet verified:
//!                                     when the next try is due
//!   broker/held/<session>             present while a session has credentials not yet dealt with:
//!                                     how far its log was checked for requests
//!   broker/asked/<grant>              present while only the broker knows of a request to revoke a
//!                                     credential: who asked, and when
//!   broker/issued/<session>           the credentials issued to a session, one per line
//!   broker/issuing/<grant>            locked while a credential is on that list and not yet in the
//!                                     session's log
//!   broker/whole/<session>            how the session's log ended when it was last found to show all
//!                                     that it has to
//!   broker/others-wait                present while work for other sessions keeps running out of
//!                                     time: when to try it again
//!   broker/receipts/<session>-<seq>.json   signed receipts, one per incident
//! ```
//!
//! A grant file never holds a secret in the clear. The few a backend needs to revoke or probe are
//! sealed ([`crate::seal`]) and erased once a probe has seen the credential dead, or a day after it
//! expired.

use std::{
    fs::{self, OpenOptions},
    io::{Read as _, Seek as _, SeekFrom, Write as _},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use sanitaire_guard::{
    engine::now_ms,
    store::{Store as GuardStore, write_atomic},
};
use sanitaire_kernel::evidence;
use sanitaire_schema::{ActorClaim, LogEntry};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// How long to wait for another broker process.
const LOCK_TIMEOUT: Duration = Duration::from_secs(10);

/// How a request to revoke a credential starts in a log entry.
const REQUEST: &[u8] = b"\"revocation_requested\"";

/// How much of a log may be read again before the marker is moved past it.
const REREAD: u64 = 64 * 1024;

/// How much of a log's end tells it from another. Each entry holds the hash of the one before it.
const LOG_END: u64 = 4096;

/// What decides whether a session's log shows all that it has to. If none of it has changed, the log
/// need not be read again.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Whole {
    /// A digest of who is exposed, and to what.
    exposed: String,
    /// How long the list of the session's credentials is, in bytes.
    issued: u64,
    /// How long the log is, in bytes, and a digest of its end.
    log: (u64, String),
}

/// A session with revocations still to be done or verified.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Pending {
    session: String,
    /// When the next try is due, in milliseconds since the Unix epoch.
    next_ms: u64,
    /// When this was written.
    #[serde(default)]
    at_ms: u64,
}

/// The longest wait between two tries at a credential that is still valid, in milliseconds.
pub(crate) const LONGEST_WAIT_MS: u64 = 60_000;

/// The longest wait once it has expired.
pub(crate) const LONGEST_WAIT_EXPIRED_MS: u64 = 3_600_000;

/// A wait until `due_ms` read from disk, or none if it is longer than any wait gets: then the clock
/// was wrong when it was written.
fn believable(due_ms: u64, now_ms: u64, longest_ms: u64) -> u64 {
    if due_ms > now_ms.saturating_add(longest_ms) {
        0
    } else {
        due_ms
    }
}

impl Pending {
    fn due(&self) -> u64 {
        let now = now_ms();
        if self.at_ms > now {
            return 0;
        }
        believable(self.next_ms, now, LONGEST_WAIT_EXPIRED_MS)
    }
}

/// A session holding credentials whose revocation may still be requested or finished.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Holding {
    session: String,
    /// Its log was checked for requests up to this byte.
    checked: u64,
}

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
    /// The server that issued it, as configured then. `None` for a static secret, and in a grant
    /// written before this was recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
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
    /// Why it was never handed out, if recording it failed. Its revocation is requested then. The
    /// holder's log names it only if recording it went wrong halfway.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failed: Option<String>,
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
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Revocation {
    /// When it was first requested, as the holder's log has it or, if that did not take the request,
    /// the broker. 0 if that record was damaged.
    pub requested_ms: u64,
    /// Position in the request order, parents first.
    pub order: u64,
    /// When the backend accepted the revocation, and what it did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked: Option<(u64, String)>,
    /// How many times revoking it failed.
    #[serde(default)]
    pub tries: u32,
    /// After a failure, when to try revoking it again.
    #[serde(default)]
    pub retry_ms: u64,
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
    /// When the broker gave up on proof: it had expired, and the last probe did not see it dead.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expired_ms: Option<u64>,
    /// When a probe last saw it working although it should have expired. Then expiry settles
    /// nothing, and only a probe that sees it dead does.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub live_after_expiry_ms: Option<u64>,
    /// Whether what settled it (the probe that saw it dead, or why there is no proof) is in the
    /// holder's evidence log, if that names the credential at all. Until then it stays queued.
    #[serde(default)]
    pub logged: bool,
    /// Who asked for it, if the holder's log has not taken the request, or only a later one: only the
    /// broker has it on record then.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asked_by: Option<String>,
}

impl Revocation {
    /// Whether nothing more is to be done: a probe saw it dead, or there will be no proof.
    #[must_use]
    pub fn closed(&self) -> bool {
        self.verified_ms.is_some() || self.unrevocable || self.expired_ms.is_some()
    }

    /// Whether it is closed and the holder's log says how.
    #[must_use]
    pub fn settled(&self) -> bool {
        self.logged && self.closed()
    }

    /// Whether the last probe that could tell saw the credential still working.
    #[must_use]
    pub fn last_seen_live(&self) -> bool {
        self.probes
            .iter()
            .rev()
            .find(|probe| probe.sight != "unclear")
            .is_some_and(|probe| probe.sight == "live")
    }
}

impl Grant {
    /// Whether the holder's log may not name the request to revoke it: it was refused after it was
    /// minted, or the log could not take the request.
    #[must_use]
    pub fn asked_off_the_log(&self) -> bool {
        self.revocation
            .as_ref()
            .is_some_and(|revocation| self.failed.is_some() || revocation.asked_by.is_some())
    }

    /// When there is next something to do about its revocation, or `None` if nothing is left.
    #[must_use]
    pub fn next_due(&self, now_ms: u64) -> Option<u64> {
        let revocation = self.revocation.as_ref()?;
        if revocation.settled() {
            return None;
        }
        if revocation.closed() {
            // Only the log entry is missing.
            return Some(now_ms);
        }
        let retry = revocation
            .revoked
            .is_none()
            .then(|| self.believable(revocation.retry_ms, now_ms));
        retry.into_iter().chain(self.next_probe(now_ms)).min()
    }

    /// `due_ms`, unless no wait for this credential is that long.
    pub(crate) fn believable(&self, due_ms: u64, now_ms: u64) -> u64 {
        let longest = if self.expires_ms <= now_ms {
            LONGEST_WAIT_EXPIRED_MS
        } else {
            LONGEST_WAIT_MS
        };
        believable(due_ms, now_ms, longest)
    }

    /// When the next probe is due, if it should be probed at all: its revocation is open, and the
    /// backend accepted it or the credential has expired.
    #[must_use]
    pub fn next_probe(&self, now_ms: u64) -> Option<u64> {
        let revocation = self.revocation.as_ref()?;
        (!revocation.closed() && (revocation.revoked.is_some() || self.expires_ms <= now_ms))
            .then(|| self.believable(revocation.next_ms, now_ms))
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
            .is_some_and(|revocation| !revocation.closed())
    }

    /// Whether `server` issued it, as far as the grant tells. One that does not record its issuer is
    /// matched by the address its first probe asked: enough to revoke it there, but no proof, as
    /// that says nothing about a namespace.
    #[must_use]
    pub fn issued_by(&self, server: &str) -> bool {
        match (&self.issuer, &self.baseline) {
            (Some(issuer), _) => issuer == server,
            (None, Some(baseline)) => {
                let address = server.split(' ').next().unwrap_or(server);
                baseline
                    .probe
                    .split_once(' ')
                    .and_then(|(_, url)| url.strip_prefix(address))
                    .is_some_and(|path| path.starts_with('/'))
            }
            (None, None) => false,
        }
    }

    /// When it expires, if it does.
    #[must_use]
    pub fn expiry(&self) -> Option<u64> {
        (self.expires_ms != u64::MAX).then_some(self.expires_ms)
    }

    /// A word for its state at `now_ms`.
    #[must_use]
    pub fn status(&self, now_ms: u64) -> &'static str {
        match &self.revocation {
            Some(revocation)
                if revocation
                    .verified_ms
                    .is_some_and(|verified_ms| verified_ms >= self.expires_ms) =>
            {
                "dead, but first seen dead after it expired"
            }
            Some(revocation) if revocation.verified_ms.is_some() => "revoked (verified)",
            Some(revocation) if revocation.unrevocable => "rotate it: cannot be revoked",
            Some(revocation) if revocation.expired_ms.is_some() => "expired, never proven dead",
            Some(revocation) if revocation.live_after_expiry_ms.is_some() => {
                "STILL WORKING after its expiry"
            }
            Some(revocation) if revocation.last_seen_live() => "STILL WORKING when last probed",
            Some(revocation) if revocation.revoked.is_some() => "revoked, not yet verified",
            Some(_) => "revocation requested",
            None if self.failed.is_some() => "never handed out",
            None if self.expires_ms <= now_ms => "expired",
            None => "live",
        }
    }

    /// The zombie window: from the request to the probe that saw it dead. `None` without such a
    /// probe, or if the clock was set back in between or the time of the request is wrong, so that
    /// nothing measured it.
    #[must_use]
    pub fn zombie_ms(&self) -> Option<u64> {
        let revocation = self.revocation.as_ref()?;
        (revocation.requested_ms >= self.issued_ms)
            .then(|| revocation.verified_ms?.checked_sub(revocation.requested_ms))?
    }

    /// When its revocation was requested, if the log did not take that request, or took a later one.
    pub(crate) fn asked_ms(&self) -> Option<u64> {
        let revocation = self.revocation.as_ref()?;
        revocation
            .asked_by
            .as_ref()
            .map(|_| revocation.requested_ms)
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
        fs::create_dir_all(&self.root).map_err(at(&self.root))?;
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(self.root.join("lock"))
            .map_err(at(&self.root.join("lock")))?;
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
        self.lock_within(LOCK_TIMEOUT)
    }

    /// [`Store::lock`], waiting at most `patience`, and no longer than that ever does.
    ///
    /// # Errors
    /// As [`Store::lock`].
    pub fn lock_within(&self, patience: Duration) -> Result<Lock, String> {
        fs::create_dir_all(&self.root).map_err(at(&self.root))?;
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(self.root.join("lock"))
            .map_err(at(&self.root.join("lock")))?;
        let deadline = Instant::now() + patience.min(LOCK_TIMEOUT);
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
                .map(|grant| Some(self.with_request(without_false_proof(grant))))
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
        fs::create_dir_all(&dir).map_err(at(&dir))?;
        restrict(&self.root);
        restrict(&dir);
        let text = serde_json::to_string_pretty(grant).map_err(|error| error.to_string())?;
        write_atomic(&path, text.as_bytes()).map_err(at(&path))?;
        restrict(&path);
        if grant.revocation.is_some() {
            self.forget_request(&grant.id);
        }
        Ok(())
    }

    /// Notes who asks to revoke a grant, and its place in the order. It is in a file of its own, so
    /// this waits for no lock. Whoever reads the grant from then on sees a request.
    ///
    /// # Errors
    /// Fails if it cannot be written.
    pub fn note_request(&self, id: &str, asked_by: &str, order: u64) -> Result<(), String> {
        self.write_marker(&self.marker("asked", id), &(asked_by, now_ms(), order))
    }

    /// Removes that note: the grant or its holder's log has the request.
    pub fn forget_request(&self, id: &str) {
        let _ = remove(&self.marker("asked", id));
    }

    /// Removes a grant. Without it, nothing here can revoke the credential or say what became of it.
    pub(crate) fn forget(&self, id: &str) {
        if let Some(path) = self.grant_path(id) {
            let _ = remove(&path);
            self.forget_request(id);
        }
    }

    /// Lists a credential as the session's before its grant is saved. Until the returned lock is
    /// dropped or this process ends, the log need not show the issue.
    ///
    /// # Errors
    /// Fails if either file cannot be written.
    pub fn begin_issuing(&self, session: &str, id: &str) -> Result<BeingIssued, String> {
        let (path, list) = (self.marker("issuing", id), self.marker("issued", session));
        let open = |path: &Path| {
            if let Some(dir) = path.parent() {
                fs::create_dir_all(dir).map_err(at(dir))?;
            }
            // Windows locks no file that is open only to be appended to.
            let mut options = OpenOptions::new();
            options.create(true).read(true).append(true);
            options.open(path).map_err(at(path))
        };
        let begin = || {
            let file = open(&path)?;
            file.try_lock().map_err(at(&path))?;
            // A list made anew names the older ones too.
            let mut ids = if list.exists() {
                Vec::new()
            } else {
                self.issued(session)
            };
            ids.push(id.to_owned());
            // On a line of its own, even if a full disk cut the last one short.
            open(&list)?
                .write_all(format!("\n{}\n", ids.join("\n")).as_bytes())
                .map_err(at(&list))?;
            Ok::<_, String>(file)
        };
        let file = begin()?;
        restrict(&self.root);
        Ok(BeingIssued { path, _file: file })
    }

    /// Whether another process is issuing a credential right now. Ask before reading its grant and
    /// the session's log: once this says no, both are final.
    #[must_use]
    pub fn is_being_issued(&self, id: &str) -> bool {
        fs::File::open(self.marker("issuing", id))
            .is_ok_and(|file| matches!(file.try_lock(), Err(fs::TryLockError::WouldBlock)))
    }

    /// The credentials issued to a session, parents first. Reads no other session's, unless the list
    /// is gone.
    pub(crate) fn issued(&self, session: &str) -> Vec<String> {
        fs::read_to_string(self.marker("issued", session)).map_or_else(
            |_| {
                let grants = self.session_grants(session).0;
                grants.into_iter().map(|grant| grant.id).collect()
            },
            |list| list.split_whitespace().map(str::to_owned).collect(),
        )
    }

    /// What there is to see of a session's log now, and whether it is as it was when
    /// [`Store::set_whole`] was last called. The log may have grown since: only `exposed` can make
    /// more entries necessary. If it was cut back or made anew, its old end is not there any more.
    pub(crate) fn whole(&self, guard: &GuardStore, session: &str, exposed: &[u8]) -> (Whole, bool) {
        let log = |length| {
            let end = log_end(&log_path(guard, session), length).unwrap_or_default();
            (length, evidence::sha256_hex(&end))
        };
        let now = Whole {
            exposed: evidence::sha256_hex(exposed),
            issued: fs::metadata(self.marker("issued", session)).map_or(0, |list| list.len()),
            log: log(log_length(guard, session)),
        };
        let same = matches!(read_marker::<Whole>(&self.marker("whole", session)), Ok(Some(then))
            if then.exposed == now.exposed && then.issued == now.issued && then.log == log(then.log.0));
        (now, same)
    }

    /// Notes that a session's log shows all that it has to.
    ///
    /// # Errors
    /// Fails if the note cannot be written.
    pub(crate) fn set_whole(&self, session: &str, whole: &Whole) -> Result<(), String> {
        self.write_marker(&self.marker("whole", session), whole)
    }

    /// Whether a grant could be saved right now, and with it the time of the next try. Costs a write.
    pub(crate) fn can_save(&self) -> bool {
        let trial = self.root.join("grants/trial");
        let saved = write_atomic(&trial, &[0; 4096]);
        saved.and_then(|()| remove(&trial)).is_ok()
    }

    /// A grant with the request noted for it, if its own file has none.
    fn with_request(&self, mut grant: Grant) -> Grant {
        if grant.revocation.is_none() {
            let path = self.marker("asked", &grant.id);
            // One that is there and cannot be read is a request all the same.
            let noted = read_marker::<(String, u64, u64)>(&path).unwrap_or_else(|_| {
                let there = path.symlink_metadata().is_ok();
                there.then(|| ("unknown".to_owned(), 0, 0))
            });
            grant.revocation = noted.map(|(asked_by, requested_ms, order)| Revocation {
                requested_ms,
                order,
                asked_by: Some(asked_by),
                ..Revocation::default()
            });
        }
        grant
    }

    /// Every grant, oldest first, and why the others cannot be read.
    #[must_use]
    pub fn read_grants(&self) -> (Vec<Grant>, Vec<String>) {
        let entries = match fs::read_dir(self.root.join("grants")) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return (Vec::new(), Vec::new());
            }
            Err(error) => return (Vec::new(), vec![format!("the grants: {error}")]),
        };
        let mut grants: Vec<Grant> = Vec::new();
        let mut errors = Vec::new();
        for path in entries.filter_map(Result::ok).map(|entry| entry.path()) {
            // Anything else is a write that was cut short before its rename.
            if path.extension().is_none_or(|extension| extension != "json") {
                continue;
            }
            match fs::read(&path)
                .map_err(|error| error.to_string())
                .and_then(|bytes| serde_json::from_slice(&bytes).map_err(|e| e.to_string()))
            {
                Ok(grant) => grants.push(self.with_request(without_false_proof(grant))),
                Err(error) => errors.push(format!("{}: {error}", path.display())),
            }
        }
        let asked = self.root.join("asked");
        // With the dot, this also needs the right to open what is in it.
        if let Err(error) = fs::read_dir(asked.join("."))
            && error.kind() != std::io::ErrorKind::NotFound
        {
            errors.push(format!("{}: {error}", asked.display()));
        }
        grants.sort_by(|a: &Grant, b| (a.issued_ms, &a.id).cmp(&(b.issued_ms, &b.id)));
        (grants, errors)
    }

    /// A session's grants, oldest first, and why others cannot be read: nothing says whose they are.
    #[must_use]
    pub fn session_grants(&self, session: &str) -> (Vec<Grant>, Vec<String>) {
        let (mut grants, unreadable) = self.read_grants();
        grants.retain(|grant| grant.session == session);
        (grants, unreadable)
    }

    /// A file of `kind` for a session.
    fn marker(&self, kind: &str, session: &str) -> PathBuf {
        self.root.join(kind).join(file_name(session))
    }

    fn write_marker(&self, path: &Path, value: &impl Serialize) -> Result<(), String> {
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir).map_err(at(dir))?;
            restrict(&self.root);
        }
        let text = serde_json::to_vec(value).map_err(|error| error.to_string())?;
        write_atomic(path, &text).map_err(at(path))
    }

    /// Every marker of `kind` with its file's name, or only the name if it cannot be read, as
    /// [`Store::damaged`] then says. Also why the directory cannot be read, if it cannot.
    #[allow(clippy::type_complexity)]
    fn markers<T: serde::de::DeserializeOwned>(
        &self,
        kind: &str,
    ) -> (Vec<(String, Option<T>)>, Vec<String>) {
        let dir = self.root.join(kind);
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return (Vec::new(), Vec::new());
            }
            Err(error) => return (Vec::new(), vec![format!("{}: {error}", dir.display())]),
        };
        let markers = entries
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .filter_map(|path| {
                let name = path.file_name()?.to_str()?;
                // Anything else is a write that was cut short before its rename.
                (name == file_name(name)).then(|| {
                    // Only the running gateway can work on its own, whatever its name.
                    let session = name
                        .strip_prefix("gateway_")
                        .map_or_else(|| name.to_owned(), crate::ledger::gateway_id);
                    (session, read_marker(&path).ok().flatten())
                })
            })
            .collect();
        (markers, Vec::new())
    }

    /// Which of the broker's notes about a session cannot be read, and why. They are taken to say
    /// that there is work to do, and a run writes them again.
    #[must_use]
    pub fn damaged(&self, session: &str) -> Vec<String> {
        let why = |path: &Path, read: Result<(), String>| {
            read.err()
                .map(|error| format!("{}: {error}", path.display()))
        };
        let pending = self.marker("pending", session);
        let held = self.marker("held", session);
        [
            why(&pending, read_marker::<Pending>(&pending).map(drop)),
            why(&held, read_marker::<Holding>(&held).map(drop)),
        ]
        .into_iter()
        .flatten()
        .collect()
    }

    /// Whether a session has revocations still to be done or verified. One `stat`.
    #[must_use]
    pub fn has_pending(&self, session: &str) -> bool {
        self.marker("pending", session).exists()
    }

    /// When the next try at a session's pending revocations is due, if it has any.
    #[must_use]
    pub fn pending_due(&self, session: &str) -> Option<u64> {
        // One that cannot be read is due now.
        read_marker::<Pending>(&self.marker("pending", session))
            .map_or(Some(0), |pending| pending.map(|pending| pending.due()))
    }

    /// Records when the next try at a session's pending revocations is due, or that it has none.
    ///
    /// # Errors
    /// Fails if the marker cannot be written or removed.
    pub fn set_pending(&self, session: &str, due_ms: Option<u64>) -> Result<(), String> {
        let path = self.marker("pending", session);
        match due_ms {
            Some(next_ms) => self.write_marker(
                &path,
                &Pending {
                    session: session.to_owned(),
                    next_ms,
                    at_ms: now_ms(),
                },
            ),
            None => remove(&path),
        }
    }

    /// Sessions with pending revocations, and when the next try at each is due, soonest first. One
    /// whose marker cannot be read is due now. Also why the list cannot be read, if it cannot.
    #[must_use]
    pub fn pending(&self) -> (Vec<(String, u64)>, Vec<String>) {
        let (markers, unreadable) = self.markers::<Pending>("pending");
        let mut pending: Vec<(String, u64)> = markers
            .into_iter()
            .map(|(name, pending)| {
                pending.map_or((name, 0), |pending| {
                    let due = pending.due();
                    (pending.session, due)
                })
            })
            .collect();
        pending.sort_by_key(|(_, next_ms)| *next_ms);
        (pending, unreadable)
    }

    /// How many times in a row working for other sessions ran out of time, and when to try again.
    #[must_use]
    pub fn others_wait(&self) -> Option<(u32, u64)> {
        let bytes = fs::read(self.root.join("others-wait")).ok()?;
        let (tries, next_ms) = serde_json::from_slice(&bytes).ok()?;
        Some((tries, believable(next_ms, now_ms(), LONGEST_WAIT_MS)))
    }

    /// Records [`Store::others_wait`]; none if `tries` is 0.
    ///
    /// # Errors
    /// Fails if it cannot be written or removed.
    pub fn set_others_wait(&self, tries: u32, next_ms: u64) -> Result<(), String> {
        let path = self.root.join("others-wait");
        if tries == 0 {
            return remove(&path);
        }
        self.write_marker(&path, &(tries, next_ms))
    }

    /// Notes that a session is about to hold a credential, before its log says so.
    ///
    /// # Errors
    /// Fails if the marker cannot be written.
    pub fn hold(&self, guard: &GuardStore, session: &str) -> Result<(), String> {
        let path = self.marker("held", session);
        if path.exists() {
            return Ok(());
        }
        self.set_checked(session, log_length(guard, session))
    }

    /// Notes that a session's log was checked for requests up to byte `checked`.
    ///
    /// # Errors
    /// Fails if the marker cannot be written.
    pub fn set_checked(&self, session: &str, checked: u64) -> Result<(), String> {
        self.write_marker(
            &self.marker("held", session),
            &Holding {
                session: session.to_owned(),
                checked,
            },
        )
    }

    /// Notes that a session holds nothing that is still to be dealt with.
    ///
    /// # Errors
    /// Fails if the marker cannot be removed.
    pub fn let_go(&self, session: &str) -> Result<(), String> {
        remove(&self.marker("held", session))
    }

    /// Whether a session holds a credential that is still to be dealt with. One `stat`.
    #[must_use]
    pub fn holds(&self, session: &str) -> bool {
        self.marker("held", session).exists()
    }

    /// Sessions holding credentials that are still to be dealt with, and why the list cannot be
    /// read, if it cannot.
    #[must_use]
    pub fn holding(&self) -> (Vec<String>, Vec<String>) {
        let (markers, unreadable) = self.markers::<Holding>("held");
        let sessions = markers
            .into_iter()
            .map(|(name, holding)| holding.map_or(name, |holding| holding.session))
            .collect();
        (sessions, unreadable)
    }

    /// Whether a session's log requests a revocation the broker has not looked at. The guard
    /// writes the log first and the queue second, so a hook killed in between leaves the request
    /// in the log alone. Reads only what the log has gained since it was last checked, and nothing
    /// but one missing file for a session that holds no credential.
    #[must_use]
    pub fn log_asks(&self, guard: &GuardStore, session: &str) -> bool {
        let checked = match read_marker::<Holding>(&self.marker("held", session)) {
            Ok(None) => return false,
            Ok(Some(holding)) => holding.checked,
            Err(_) => 0,
        };
        let gained = fs::File::open(log_path(guard, session)).and_then(|mut log| {
            let length = log.metadata()?.len();
            // Shorter than before: something is wrong with it, so read all of it.
            let from = if length < checked { 0 } else { checked };
            let mut gained = Vec::new();
            if length > from {
                log.seek(SeekFrom::Start(from))?;
                log.read_to_end(&mut gained)?;
            }
            Ok((from, gained))
        });
        let Ok((from, gained)) = gained else {
            return false;
        };
        if asks(&gained) {
            return true;
        }
        // Up to the last whole line: another hook may be writing the next one.
        let whole = gained
            .iter()
            .rposition(|&byte| byte == b'\n')
            .map_or(0, |last| last as u64 + 1);
        if whole >= REREAD {
            let _ = self.set_checked(session, from + whole);
        }
        false
    }

    /// Whether a session's log requests any revocation, looked at or not. Reads all of it, but does
    /// not parse it.
    ///
    /// # Errors
    /// Fails if there is a log and it cannot be read.
    pub fn log_requests(&self, guard: &GuardStore, session: &str) -> Result<bool, String> {
        match fs::read(log_path(guard, session)) {
            Ok(log) => Ok(asks(&log)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error.to_string()),
        }
    }

    /// Where the receipt goes for the incident whose first request is entry `seq` of a session's
    /// log.
    #[must_use]
    pub fn receipt_path(&self, session: &str, seq: u64) -> PathBuf {
        self.root
            .join("receipts")
            .join(format!("{}-{seq}.json", file_name(session)))
    }
}

/// A session's id as a file name.
fn file_name(session: &str) -> String {
    session
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c
            } else {
                '_'
            }
        })
        .take(128)
        .collect()
}

/// Held while a credential is issued: see [`Store::begin_issuing`].
#[derive(Debug)]
pub struct BeingIssued {
    path: PathBuf,
    _file: fs::File,
}

impl Drop for BeingIssued {
    fn drop(&mut self) {
        let _ = remove(&self.path);
    }
}

/// A session's log, without waiting for its lock: whole batches of entries are written to it.
pub(crate) fn read_log(guard: &GuardStore, session: &str) -> Result<Vec<LogEntry>, String> {
    let log = match fs::read(log_path(guard, session)) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        log => log.map_err(|error| error.to_string())?,
    };
    log.split(|&byte| byte == b'\n')
        .filter(|line| !line.trim_ascii().is_empty())
        .map(|line| serde_json::from_slice(line).map_err(|error| error.to_string()))
        .collect()
}

/// The end of the first `length` bytes of a log.
fn log_end(log: &Path, length: u64) -> std::io::Result<Vec<u8>> {
    let mut log = fs::File::open(log)?;
    log.seek(SeekFrom::Start(length.saturating_sub(LOG_END)))?;
    let mut end = Vec::new();
    log.take(length.min(LOG_END)).read_to_end(&mut end)?;
    Ok(end)
}

/// Says which file or directory an error is about.
fn at<E: std::fmt::Display>(path: &Path) -> impl FnOnce(E) -> String {
    move |error| format!("{}: {error}", path.display())
}

/// A marker, or `None` if there is none.
fn read_marker<T: serde::de::DeserializeOwned>(path: &Path) -> Result<Option<T>, String> {
    match fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|error| error.to_string()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.to_string()),
    }
}

fn remove(path: &Path) -> Result<(), String> {
    match fs::remove_file(path) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error.to_string()),
        _ => Ok(()),
    }
}

/// Whether part of a log has a request to revoke a credential.
fn asks(log: &[u8]) -> bool {
    log.windows(REQUEST.len()).any(|part| part == REQUEST)
}

fn log_path(guard: &GuardStore, session: &str) -> PathBuf {
    guard.session_dir(session).join("log.jsonl")
}

/// How long a session's log is, in bytes.
pub(crate) fn log_length(guard: &GuardStore, session: &str) -> u64 {
    fs::metadata(log_path(guard, session)).map_or(0, |log| log.len())
}

/// Before ADR-0024 an expiry was kept as a probe that saw the credential dead. None ran, so it is
/// read as what it was.
fn without_false_proof(mut grant: Grant) -> Grant {
    if let Some(revocation) = grant.revocation.as_mut()
        && revocation
            .probes
            .iter()
            .any(|probe| probe.probe.starts_with(crate::receipt::NO_PROBE))
    {
        revocation
            .probes
            .retain(|probe| !probe.probe.starts_with(crate::receipt::NO_PROBE));
        revocation.expired_ms = revocation.verified_ms.take();
    }
    grant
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
