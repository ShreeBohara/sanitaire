//! State on disk.
//!
//! ```text
//! $SANITAIRE_HOME/                      (default ~/.sanitaire)
//!   guard.toml                          the user's configuration
//!   guard/key                           seed of the kernels' signing keys (mode 0600)
//!   guard/sessions/<session>/
//!     log.jsonl                         the evidence log: one entry per line, hash-chained
//!     session.json                      the guard's bookkeeping
//!     journal.jsonl                     one line per hook call that changed something
//!     checkpoint.json                   a signed checkpoint, written when the session ends
//!     revocations.jsonl                 broker credentials queued for revocation (see below)
//!     lock                              held while a hook reads and updates the session
//!   guard/projects/<hash>/taint.jsonl   files written by exposed sessions, across sessions
//!   guard/claude/<pid>                  the session the Claude process <pid> last started
//! ```
//!
//! The evidence log is the security state: each hook call resumes the session's kernel from it
//! (`Kernel::resume`) and appends what the call added. `session.json` is replaced atomically, so
//! a reader without the lock always sees a complete file.
//!
//! When the fence requests revocation of credentials the broker issued, the call that requested
//! it appends them to `revocations.jsonl` right after the log, under the lock. The broker carries
//! them out afterwards, outside the lock, and removes them once each is verified, so a hook killed
//! between the two loses no request.

use std::{
    fs::{self, File, OpenOptions},
    io::{BufRead, BufReader, Read as _, Seek as _, SeekFrom, Write as _},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use sanitaire_kernel::evidence;
use sanitaire_schema::LogEntry;
use serde::{Serialize, de::DeserializeOwned};

/// The state directory.
#[derive(Debug, Clone)]
pub struct Store {
    root: PathBuf,
}

/// How long a hook waits for a session's lock before failing closed. Parallel tool calls contend
/// for it, but each holder keeps it for about a millisecond.
pub const LOCK_TIMEOUT: Duration = Duration::from_secs(5);

impl Store {
    /// A store rooted at `root` (`SANITAIRE_HOME`).
    #[must_use]
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// The root directory.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    fn guard(&self) -> PathBuf {
        self.root.join("guard")
    }

    /// The key of the policies an earlier build validated ([`sanitaire_kernel::Kernel::policy_key`]),
    /// if any. A cache: a wrong or stale key only means the policies are validated again.
    #[must_use]
    pub fn validated_policies(&self) -> Option<String> {
        fs::read_to_string(self.guard().join("policies.validated"))
            .ok()
            .map(|key| key.trim().to_owned())
    }

    /// Stores the key of policies a build has just validated.
    ///
    /// # Errors
    /// Fails if it cannot be written.
    pub fn write_validated_policies(&self, key: &str) -> Result<(), String> {
        fs::create_dir_all(self.guard()).map_err(|error| error.to_string())?;
        write_atomic(&self.guard().join("policies.validated"), key.as_bytes())
    }

    /// The seed of the kernels' signing keys, created on first use. It is a secret: it signs the
    /// checkpoints that make logs tamper-evident.
    ///
    /// # Errors
    /// Fails if the key cannot be read or created.
    pub fn key_seed(&self) -> Result<String, String> {
        let path = self.guard().join("key");
        match fs::read_to_string(&path) {
            Ok(seed) if seed.trim().len() == 64 => return Ok(seed.trim().to_owned()),
            Ok(_) => return Err(format!("{} is not a 32-byte hex seed", path.display())),
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                return Err(format!("{}: {error}", path.display()));
            }
            Err(_) => {}
        }
        fs::create_dir_all(self.guard()).map_err(|error| error.to_string())?;
        let mut seed = [0u8; 32];
        getrandom::getrandom(&mut seed).map_err(|error| error.to_string())?;
        let seed = hex::encode(seed);
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(&path) {
            Ok(mut file) => {
                file.write_all(seed.as_bytes())
                    .map_err(|error| error.to_string())?;
                Ok(seed)
            }
            // Another hook created it first; use theirs.
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => self.key_seed(),
            Err(error) => Err(format!("{}: {error}", path.display())),
        }
    }

    /// The directory of a session. Claude Code's session ids are UUIDs; anything else is hashed
    /// so it cannot name a path outside the store.
    #[must_use]
    pub fn session_dir(&self, session: &str) -> PathBuf {
        self.guard().join("sessions").join(safe_name(session))
    }

    /// The directory of a project's cross-session state.
    #[must_use]
    pub fn project_dir(&self, project: &str) -> PathBuf {
        self.guard()
            .join("projects")
            .join(&evidence::sha256_hex(project.as_bytes())[..16])
    }

    /// Locks a session, creating its directory.
    ///
    /// # Errors
    /// Fails if the directory cannot be created or the lock is not acquired within
    /// [`LOCK_TIMEOUT`].
    pub fn lock(&self, session: &str) -> Result<Locked, String> {
        lock_dir(self.session_dir(session), LOCK_TIMEOUT)
    }

    /// The directory of a gateway's state (`sanitaire gateway`).
    #[must_use]
    pub fn gateway_dir(&self, name: &str) -> PathBuf {
        self.root.join("gateway").join(safe_name(name))
    }

    /// Records that the Claude process `pid` is running `session`. `SessionStart` writes it, so a
    /// process Claude started (an MCP server behind `sanitaire mcp run`) can check which session it
    /// belongs to against something the agent cannot set.
    ///
    /// # Errors
    /// Fails if it cannot be written.
    pub fn record_claude_session(&self, pid: u32, session: &str) -> Result<(), String> {
        let dir = self.guard().join("claude");
        fs::create_dir_all(&dir).map_err(|error| error.to_string())?;
        write_atomic(&dir.join(pid.to_string()), session.as_bytes())
    }

    /// The session the Claude process `pid` last started, if the guard saw it start one.
    #[must_use]
    pub fn claude_session(&self, pid: u32) -> Option<String> {
        fs::read_to_string(self.guard().join("claude").join(pid.to_string()))
            .ok()
            .map(|session| session.trim().to_owned())
            .filter(|session| !session.is_empty())
    }

    /// Whether a session has credentials queued for the broker to revoke. One `stat`, without
    /// the lock: hooks call it on every event.
    #[must_use]
    pub fn has_queued_revocations(&self, session: &str) -> bool {
        self.session_dir(session).join(REVOCATIONS).exists()
    }

    /// Reads a session's bookkeeping without locking it.
    ///
    /// # Errors
    /// Fails if the file exists but cannot be read or parsed.
    pub fn peek<T: DeserializeOwned>(&self, session: &str) -> Result<Option<T>, String> {
        read_json(&self.session_dir(session).join("session.json"))
    }

    /// Every session directory, most recently updated first.
    #[must_use]
    pub fn sessions(&self) -> Vec<(String, std::time::SystemTime)> {
        let Ok(entries) = fs::read_dir(self.guard().join("sessions")) else {
            return Vec::new();
        };
        let mut sessions: Vec<_> = entries
            .filter_map(Result::ok)
            .filter_map(|entry| {
                let modified = entry
                    .path()
                    .join("session.json")
                    .metadata()
                    .and_then(|metadata| metadata.modified())
                    .ok()?;
                Some((entry.file_name().to_string_lossy().into_owned(), modified))
            })
            .collect();
        sessions.sort_by_key(|(_, modified)| std::cmp::Reverse(*modified));
        sessions
    }

    /// Lines of a project's taint ledger.
    #[must_use]
    pub fn taint_ledger<T: DeserializeOwned>(&self, project: &str) -> Vec<T> {
        read_lines(&self.project_dir(project).join("taint.jsonl"))
    }

    /// Appends to a project's taint ledger.
    ///
    /// # Errors
    /// Fails if the ledger cannot be written.
    pub fn append_taint<T: Serialize>(&self, project: &str, record: &T) -> Result<(), String> {
        let dir = self.project_dir(project);
        fs::create_dir_all(&dir).map_err(|error| error.to_string())?;
        append_lines(&dir.join("taint.jsonl"), std::slice::from_ref(record)).map(|_| ())
    }

    /// Replaces a project's taint ledger.
    ///
    /// # Errors
    /// Fails if the ledger cannot be written.
    pub fn write_taints<T: Serialize>(&self, project: &str, records: &[T]) -> Result<(), String> {
        let dir = self.project_dir(project);
        fs::create_dir_all(&dir).map_err(|error| error.to_string())?;
        let mut text = String::new();
        for record in records {
            text.push_str(&serde_json::to_string(record).map_err(|error| error.to_string())?);
            text.push('\n');
        }
        write_atomic(&dir.join("taint.jsonl"), text.as_bytes())
    }
}

/// A snapshot of a session's kernel, and where the log entry it follows sits in `log.jsonl`.
#[derive(Debug, Clone, Serialize, serde::Deserialize)]
pub struct StoredSnapshot {
    /// The snapshot.
    pub snapshot: sanitaire_kernel::Snapshot,
    /// Byte offset where the line of the snapshot's entry starts.
    pub line_start: u64,
    /// Byte offset just past that line, where the entries after it start.
    pub line_end: u64,
}

/// Locks a directory holding a kernel's log, creating it: a session's, or a gateway's.
///
/// # Errors
/// Fails if the directory cannot be created or the lock is not acquired within `timeout`.
pub fn lock_dir(dir: PathBuf, timeout: Duration) -> Result<Locked, String> {
    fs::create_dir_all(&dir).map_err(|error| format!("{}: {error}", dir.display()))?;
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(dir.join("lock"))
        .map_err(|error| error.to_string())?;
    let deadline = Instant::now() + timeout;
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(Locked { dir, _file: file }),
            Err(fs::TryLockError::WouldBlock) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(2));
            }
            Err(fs::TryLockError::WouldBlock) => {
                return Err(format!(
                    "timed out waiting for the lock on {}",
                    dir.display()
                ));
            }
            Err(fs::TryLockError::Error(error)) => return Err(error.to_string()),
        }
    }
}

/// A locked session directory. Dropping it releases the lock.
#[derive(Debug)]
pub struct Locked {
    dir: PathBuf,
    _file: File,
}

impl Locked {
    /// The directory.
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// The evidence log.
    ///
    /// # Errors
    /// Fails if a line does not parse. A torn last line (from a crash mid-write) is an error too:
    /// the guard fails closed rather than guess.
    pub fn read_log(&self) -> Result<Vec<LogEntry>, String> {
        let path = self.dir.join("log.jsonl");
        let file = match File::open(&path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(error.to_string()),
        };
        BufReader::new(file)
            .lines()
            .enumerate()
            .filter(|(_, line)| line.as_ref().map_or(true, |line| !line.trim().is_empty()))
            .map(|(number, line)| {
                let line = line.map_err(|error| error.to_string())?;
                serde_json::from_str(&line)
                    .map_err(|error| format!("log.jsonl line {}: {error}", number + 1))
            })
            .collect()
    }

    /// Appends entries to the evidence log. Returns where the last appended line starts and ends,
    /// for a snapshot taken after it.
    ///
    /// # Errors
    /// Fails if the log cannot be written.
    pub fn append_log(&self, entries: &[LogEntry]) -> Result<Option<(u64, u64)>, String> {
        let path = self.dir.join("log.jsonl");
        let before = fs::metadata(&path).map_or(0, |metadata| metadata.len());
        let Some(last_start) = append_lines(&path, entries)? else {
            return Ok(None);
        };
        let after = fs::metadata(&path)
            .map_err(|error| error.to_string())?
            .len();
        Ok(Some((before + last_start, after)))
    }

    /// The snapshot of the session's kernel, if there is one that parses.
    #[must_use]
    pub fn read_snapshot(&self) -> Option<StoredSnapshot> {
        read_json(&self.dir.join("snapshot.json")).ok().flatten()
    }

    /// Replaces the snapshot atomically.
    ///
    /// # Errors
    /// Fails if it cannot be written.
    pub fn write_snapshot(&self, snapshot: &StoredSnapshot) -> Result<(), String> {
        let text = serde_json::to_vec(snapshot).map_err(|error| error.to_string())?;
        write_atomic(&self.dir.join("snapshot.json"), &text)
    }

    /// The log entry whose line spans `start..end`, and every entry after it, without reading
    /// the entries before it.
    ///
    /// # Errors
    /// Fails if the log is shorter than `end`, the span is not one whole line holding an entry,
    /// or a later line does not parse.
    pub fn read_log_after(
        &self,
        start: u64,
        end: u64,
    ) -> Result<(LogEntry, Vec<LogEntry>), String> {
        let path = self.dir.join("log.jsonl");
        let mut file = File::open(&path).map_err(|error| error.to_string())?;
        let length = file.metadata().map_err(|error| error.to_string())?.len();
        if start >= end || end > length {
            return Err("the snapshot's entry is past the end of the log".to_owned());
        }
        file.seek(SeekFrom::Start(start))
            .map_err(|error| error.to_string())?;
        let mut text = String::new();
        file.read_to_string(&mut text)
            .map_err(|error| error.to_string())?;
        let split = usize::try_from(end - start).map_err(|error| error.to_string())?;
        let (line, rest) = text
            .split_at_checked(split)
            .ok_or("the snapshot's entry does not end on a character boundary")?;
        let line = line
            .strip_suffix('\n')
            .filter(|line| !line.contains('\n'))
            .ok_or("the snapshot's entry is not one line")?;
        let base = serde_json::from_str(line).map_err(|error| format!("log.jsonl: {error}"))?;
        let tail = rest
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(|line| serde_json::from_str(line).map_err(|error| format!("log.jsonl: {error}")))
            .collect::<Result<_, String>>()?;
        Ok((base, tail))
    }

    /// The bookkeeping, if any.
    ///
    /// # Errors
    /// Fails if the file exists but cannot be parsed.
    pub fn read_state<T: DeserializeOwned>(&self) -> Result<Option<T>, String> {
        read_json(&self.dir.join("session.json"))
    }

    /// Replaces the bookkeeping atomically.
    ///
    /// # Errors
    /// Fails if it cannot be written.
    pub fn write_state<T: Serialize>(&self, state: &T) -> Result<(), String> {
        let text = serde_json::to_vec_pretty(state).map_err(|error| error.to_string())?;
        write_atomic(&self.dir.join("session.json"), &text)
    }

    /// Appends a journal record. Journal failures are not fatal: the evidence log is the record.
    pub fn journal<T: Serialize>(&self, record: &T) {
        let _ = append_lines(
            &self.dir.join("journal.jsonl"),
            std::slice::from_ref(record),
        );
    }

    /// Queues credentials for the broker to revoke: one line per call that requested any.
    ///
    /// # Errors
    /// Fails if the queue cannot be written.
    pub fn queue_revocations(&self, credentials: &[&String], at_ms: u64) -> Result<(), String> {
        append_lines(
            &self.dir.join(REVOCATIONS),
            &[serde_json::json!({ "at_ms": at_ms, "credentials": credentials })],
        )
        .map(|_| ())
    }

    /// Credentials queued for revocation, in the order they were requested, each once.
    #[must_use]
    pub fn queued_revocations(&self) -> Vec<String> {
        let mut queued = Vec::new();
        for line in read_lines::<serde_json::Value>(&self.dir.join(REVOCATIONS)) {
            for credential in line["credentials"].as_array().into_iter().flatten() {
                if let Some(credential) = credential.as_str()
                    && !queued.iter().any(|seen| seen == credential)
                {
                    queued.push(credential.to_owned());
                }
            }
        }
        queued
    }

    /// Removes `done` from the queue, and the queue itself once it is empty.
    ///
    /// # Errors
    /// Fails if the queue cannot be rewritten.
    pub fn dequeue_revocations(&self, done: &[String]) -> Result<(), String> {
        let path = self.dir.join(REVOCATIONS);
        let left: Vec<String> = self
            .queued_revocations()
            .into_iter()
            .filter(|credential| !done.contains(credential))
            .collect();
        if left.is_empty() {
            return match fs::remove_file(&path) {
                Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                    Err(format!("{}: {error}", path.display()))
                }
                _ => Ok(()),
            };
        }
        let line = serde_json::to_string(&serde_json::json!({ "credentials": left }))
            .map_err(|error| error.to_string())?;
        write_atomic(&path, format!("{line}\n").as_bytes())
    }

    /// Writes a file in the session directory atomically.
    ///
    /// # Errors
    /// Fails if it cannot be written.
    pub fn write_file(&self, name: &str, contents: &[u8]) -> Result<(), String> {
        write_atomic(&self.dir.join(name), contents)
    }
}

/// The revocation queue's file name, in a session directory.
const REVOCATIONS: &str = "revocations.jsonl";

fn safe_name(session: &str) -> String {
    let safe = !session.is_empty()
        && session.len() <= 128
        && session != "."
        && session != ".."
        && session
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
    if safe {
        session.to_owned()
    } else {
        format!("h-{}", &evidence::sha256_hex(session.as_bytes())[..32])
    }
}

fn read_json<T: DeserializeOwned>(path: &Path) -> Result<Option<T>, String> {
    match fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|error| format!("{}: {error}", path.display())),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(format!("{}: {error}", path.display())),
    }
}

fn read_lines<T: DeserializeOwned>(path: &Path) -> Vec<T> {
    fs::read_to_string(path)
        .map(|text| {
            text.lines()
                .filter_map(|line| serde_json::from_str(line).ok())
                .collect()
        })
        .unwrap_or_default()
}

/// Appends one line per record. Returns where the last line starts within what was written, or
/// `None` when there was nothing to write.
fn append_lines<T: Serialize>(path: &Path, records: &[T]) -> Result<Option<u64>, String> {
    if records.is_empty() {
        return Ok(None);
    }
    let mut text = String::new();
    let mut last_start = 0;
    for record in records {
        last_start = text.len();
        text.push_str(&serde_json::to_string(record).map_err(|error| error.to_string())?);
        text.push('\n');
    }
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|error| format!("{}: {error}", path.display()))?;
    // One write call per batch, so concurrent readers never see half a record from a running
    // process. No fsync: on macOS it is F_FULLFSYNC, which costs milliseconds on every hook call.
    // A power failure can lose the newest entries or tear the last line; a torn log fails closed.
    file.write_all(text.as_bytes())
        .map_err(|error| error.to_string())?;
    Ok(Some(last_start as u64))
}

/// Replaces a file atomically: writes a temporary file beside it, then renames it over.
///
/// # Errors
/// Fails if the temporary file cannot be written or renamed.
pub fn write_atomic(path: &Path, contents: &[u8]) -> Result<(), String> {
    let temporary = path.with_extension(format!("tmp-{}", std::process::id()));
    let mut file = File::create(&temporary).map_err(|error| error.to_string())?;
    file.write_all(contents)
        .map_err(|error| error.to_string())?;
    drop(file);
    fs::rename(&temporary, path).map_err(|error| error.to_string())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn session_ids_cannot_escape_the_store() {
        let store = Store::new("/state");
        assert!(
            store
                .session_dir("2b4e-91aa")
                .ends_with("sessions/2b4e-91aa")
        );
        let escaped = store.session_dir("../../etc");
        assert!(escaped.starts_with("/state/guard/sessions"));
        assert!(
            escaped
                .file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("h-")
        );
    }

    #[test]
    fn the_key_is_created_once_and_private() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path());
        let seed = store.key_seed().unwrap();
        assert_eq!(seed.len(), 64);
        assert_eq!(store.key_seed().unwrap(), seed);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(dir.path().join("guard/key"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    #[test]
    fn locks_are_exclusive() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path());
        let held = store.lock("s").unwrap();
        let other = std::thread::spawn({
            let store = store.clone();
            move || store.lock("s").map(|_| ())
        });
        std::thread::sleep(Duration::from_millis(50));
        drop(held);
        assert!(other.join().unwrap().is_ok());
    }
}
