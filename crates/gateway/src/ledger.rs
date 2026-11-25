//! The gateway's kernel and its evidence log on disk.
//!
//! ```text
//! $SANITAIRE_HOME/gateway/<name>/
//!   log.jsonl          the evidence log, hash-chained: the security state
//!   snapshot.json      a verified snapshot of the kernel, so a restart replays only what follows it
//!   revocations.jsonl  credentials the broker issued whose revocation the log requests, until
//!                      the broker has revoked them and a probe has shown each one dead
//!   lock               held for as long as the gateway runs
//! ```
//!
//! One kernel holds every caller, tool and server the gateway has seen, so exposure crosses from
//! one agent to another wherever a flow connects them: an agent that writes to a stateful server
//! after reading something untrusted exposes the next agent that reads from it.
//!
//! Every change is appended to the log before the gateway acts on it or answers. If the log cannot
//! be written, the in-memory kernel no longer matches the log, so the ledger refuses everything
//! from then on: the gateway fails closed until it is restarted. The same goes for the revocation
//! queue: when a change requests the revocation of a credential the broker issued (the fence, as a
//! caller becomes exposed), the request is queued in the same step, and the broker is woken.

use std::{path::PathBuf, sync::Arc, time::Duration};

use sanitaire_guard::{
    engine::{BROKER_CREDENTIALS, now_ms},
    store::{Locked, StoredSnapshot, lock_dir},
};
use sanitaire_kernel::{Kernel, KernelBuilder, KernelError};
use sanitaire_schema::{EventBody, KernelConfig, LogEntry};
use tokio::sync::Notify;

/// How long opening waits for another process to let go of the directory.
const LOCK_WAIT: Duration = Duration::from_millis(500);

/// Entries after which a snapshot is written.
const SNAPSHOT_EVERY: usize = 512;

/// A kernel whose every change is in its log on disk.
#[derive(Debug)]
pub struct Ledger {
    locked: Locked,
    kernel: Kernel,
    persisted: usize,
    since_snapshot: usize,
    poisoned: Option<String>,
    wake: Option<Arc<Notify>>,
}

impl Ledger {
    /// Opens the ledger in `dir`, resuming its kernel from the snapshot and the log after it, or
    /// from the whole log, or starting a new one.
    ///
    /// # Errors
    /// Fails if another process holds the directory, or the log does not verify.
    pub fn open(dir: PathBuf, config: KernelConfig) -> Result<Self, String> {
        let locked = lock_dir(dir, LOCK_WAIT)
            .map_err(|error| format!("{error}: is another gateway with this name running?"))?;
        let from_snapshot = locked.read_snapshot().and_then(|stored| {
            let (base, tail) = locked
                .read_log_after(stored.line_start, stored.line_end)
                .ok()?;
            KernelBuilder::new(config.clone())
                .resume_from_snapshot(stored.snapshot, base, tail)
                .ok()
        });
        let kernel = match from_snapshot {
            Some(kernel) => kernel,
            None => {
                let log = locked.read_log()?;
                if log.is_empty() {
                    Kernel::new(config).map_err(|error| error.to_string())?
                } else {
                    Kernel::resume(config, log)
                        .map_err(|error| format!("the gateway's log does not resume: {error}"))?
                }
            }
        };
        let persisted = kernel.log().len();
        Ok(Self {
            locked,
            kernel,
            persisted,
            since_snapshot: 0,
            poisoned: None,
            wake: None,
        })
    }

    /// Wakes `wake` whenever a change queues revocations for the broker.
    pub fn set_wake(&mut self, wake: Arc<Notify>) {
        self.wake = Some(wake);
    }

    /// Credentials queued for the broker to revoke, in the order they were requested.
    #[must_use]
    pub fn queued_revocations(&self) -> Vec<String> {
        self.locked.queued_revocations()
    }

    /// Queues credentials for the broker to revoke, and wakes it.
    ///
    /// # Errors
    /// Fails if the queue cannot be written.
    pub fn queue_revocations(&self, credentials: &[String]) -> Result<(), String> {
        if credentials.is_empty() {
            return Ok(());
        }
        let refs: Vec<&String> = credentials.iter().collect();
        self.locked.queue_revocations(&refs, now_ms())?;
        if let Some(wake) = &self.wake {
            wake.notify_one();
        }
        Ok(())
    }

    /// Removes credentials the broker has finished with from the queue.
    ///
    /// # Errors
    /// Fails if the queue cannot be rewritten.
    pub fn dequeue_revocations(&self, done: &[String]) -> Result<(), String> {
        if done.is_empty() {
            return Ok(());
        }
        self.locked.dequeue_revocations(done)
    }

    /// The whole log as written on disk, from the first entry.
    ///
    /// # Errors
    /// Fails if it cannot be read.
    pub fn read_log(&self) -> Result<Vec<LogEntry>, String> {
        self.locked.read_log()
    }

    /// Reads a JSON file of the gateway's next to its log, if there is one that parses.
    #[must_use]
    pub fn read_json<T: serde::de::DeserializeOwned>(&self, name: &str) -> Option<T> {
        let text = std::fs::read(self.locked.dir().join(name)).ok()?;
        serde_json::from_slice(&text).ok()
    }

    /// Replaces a JSON file of the gateway's next to its log, atomically.
    ///
    /// # Errors
    /// Fails if it cannot be written.
    pub fn write_json<T: serde::Serialize>(&self, name: &str, value: &T) -> Result<(), String> {
        let text = serde_json::to_vec_pretty(value).map_err(|error| error.to_string())?;
        self.locked.write_file(name, &text)
    }

    /// The kernel, to read.
    ///
    /// # Errors
    /// Fails once the log could not be written.
    pub fn kernel(&self) -> Result<&Kernel, String> {
        match &self.poisoned {
            Some(why) => Err(why.clone()),
            None => Ok(&self.kernel),
        }
    }

    /// Runs `change` on the kernel and appends what it recorded to the log.
    ///
    /// # Errors
    /// Fails if `change` fails (and then nothing changed), or the log cannot be written (and then
    /// the ledger refuses everything from now on).
    pub fn apply<T>(
        &mut self,
        change: impl FnOnce(&mut Kernel) -> Result<T, KernelError>,
    ) -> Result<T, String> {
        if let Some(why) = &self.poisoned {
            return Err(why.clone());
        }
        let value = change(&mut self.kernel).map_err(|error| error.to_string())?;
        self.persist()?;
        Ok(value)
    }

    fn persist(&mut self) -> Result<(), String> {
        let new = &self.kernel.log()[self.persisted..];
        if new.is_empty() {
            return Ok(());
        }
        let queued: Vec<String> = new
            .iter()
            .filter_map(|entry| match &entry.event.body {
                EventBody::RevocationRequested { credential, .. }
                    if credential.0.starts_with(BROKER_CREDENTIALS) =>
                {
                    Some(credential.0.clone())
                }
                _ => None,
            })
            .collect();
        match self.locked.append_log(new) {
            Ok(span) => {
                self.persisted = self.kernel.log().len();
                self.since_snapshot += new.len();
                // The broker revokes outside this lock: queue its requests durably first. A queue
                // that cannot be written leaves a requested revocation nobody will carry out.
                if let Err(error) = self.queue_revocations(&queued) {
                    let why = format!(
                        "the gateway could not queue revocations for the broker ({error}) and refuses everything until it is restarted"
                    );
                    self.poisoned = Some(why.clone());
                    return Err(why);
                }
                if self.since_snapshot >= SNAPSHOT_EVERY
                    && let Some((line_start, line_end)) = span
                {
                    self.snapshot(line_start, line_end);
                }
                Ok(())
            }
            Err(error) => {
                let why = format!(
                    "the gateway could not write its evidence log ({error}) and refuses everything until it is restarted"
                );
                self.poisoned = Some(why.clone());
                Err(why)
            }
        }
    }

    /// A snapshot is a cache: failing to write one costs a longer replay, nothing else.
    fn snapshot(&mut self, line_start: u64, line_end: u64) {
        if let Ok(snapshot) = self.kernel.snapshot()
            && self
                .locked
                .write_snapshot(&StoredSnapshot {
                    snapshot,
                    line_start,
                    line_end,
                })
                .is_ok()
        {
            self.since_snapshot = 0;
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::collections::BTreeMap;

    use sanitaire_schema::{ClockConfig, NodeId, NodeKind};

    use super::*;

    fn config() -> KernelConfig {
        KernelConfig {
            kernel: NodeId("spiffe://example.org/sanitaire/gateway".to_owned()),
            episode: "gateway/test".to_owned(),
            clock: ClockConfig::System,
            key_seed: Some("0a".repeat(32)),
            policies: String::new(),
            trusted_kernels: Vec::new(),
            trust_domains: BTreeMap::new(),
        }
    }

    #[test]
    fn revocations_of_broker_credentials_are_queued_with_the_log() {
        let dir = tempfile::tempdir().unwrap();
        let mut ledger = Ledger::open(dir.path().join("gateway"), config()).unwrap();
        let wake = Arc::new(Notify::new());
        ledger.set_wake(wake.clone());
        let brokered = NodeId("credential://broker/reports/g-0123456789abcdef".to_owned());
        let other = NodeId("credential://env/AWS_SECRET_ACCESS_KEY".to_owned());
        for node in [&brokered, &other] {
            ledger
                .apply(|kernel| {
                    kernel.register_node(
                        node.clone(),
                        NodeKind::Credential,
                        Some(sanitaire_schema::Sensitivity::High),
                        None,
                    )
                })
                .unwrap();
        }
        ledger
            .apply(|kernel| kernel.revoke_all(&[brokered.clone(), other], "test".to_owned()))
            .unwrap();
        // Only what the broker issued is its to revoke, and it is woken for it.
        assert_eq!(ledger.queued_revocations(), vec![brokered.0.clone()]);
        let woken = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap()
            .block_on(async {
                tokio::time::timeout(Duration::from_secs(1), wake.notified())
                    .await
                    .is_ok()
            });
        assert!(woken);
        ledger.dequeue_revocations(&[brokered.0]).unwrap();
        assert!(ledger.queued_revocations().is_empty());
    }

    #[test]
    fn changes_survive_a_restart_and_a_second_gateway_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gateway");
        {
            let mut ledger = Ledger::open(path.clone(), config()).unwrap();
            ledger
                .apply(|kernel| {
                    kernel.register_node(
                        NodeId("spiffe://example.org/agent/a".to_owned()),
                        NodeKind::Agent,
                        None,
                        None,
                    )
                })
                .unwrap();
            // A failed change records nothing.
            assert!(
                ledger
                    .apply(|kernel| kernel.register_node(
                        NodeId("spiffe://example.org/agent/a".to_owned()),
                        NodeKind::Agent,
                        None,
                        None,
                    ))
                    .is_err()
            );
            let error = Ledger::open(path.clone(), config()).unwrap_err();
            assert!(error.contains("lock"), "{error}");
        }
        let ledger = Ledger::open(path, config()).unwrap();
        let kernel = ledger.kernel().unwrap();
        assert_eq!(kernel.log().len(), 1);
        assert!(
            kernel
                .compartment(&NodeId("spiffe://example.org/agent/a".to_owned()))
                .is_ok()
        );
    }
}
