//! Credentials per caller.
//!
//! A server whose credential is `broker = "<name>"` gets one of its own for each caller. The
//! broker issues it through the gateway's ledger the first time the caller calls the server, if
//! the gate lets the caller obtain it, and the gateway presents it upstream on that caller's
//! requests only. The caller never sees it.
//!
//! When the caller becomes exposed, the fence requests the revocation of every high-sensitivity
//! credential it holds; the ledger queues the request in the same step and wakes the revocation
//! worker, which has the broker revoke each credential and probe it until a probe sees it dead,
//! recording every probe in the gateway's evidence log and writing a receipt. A credential whose
//! revocation is requested is never presented again, and an exposed caller gets no new one, so it
//! loses the server.

use std::{
    collections::BTreeMap,
    path::Path,
    sync::{Arc, Mutex, MutexGuard, Weak},
    time::Duration,
};

use axum::http::HeaderValue;
use sanitaire_broker::{Broker, CascadeReport, CredentialRequest, ledger::Ledger};
use sanitaire_guard::{Env, engine::now_ms};
use sanitaire_schema::NodeId;
use serde_json::{Value, json};
use tokio::sync::{Notify, watch};
use zeroize::Zeroizing;

use crate::{config::Config, gate::Gate, server::Upstream};

/// How often the worker retries revocations that are not verified yet.
const RETRY: Duration = Duration::from_secs(15);

/// The most a cached credential is reused before it expires: it is replaced this long before.
const RENEW_MS: u64 = 60_000;

/// A header's name, lowercased, and its value.
pub type Header = (String, Zeroizing<String>);

/// The credentials issued, by caller and server.
type Holdings = BTreeMap<(String, String), Held>;

/// The locks held while credentials are issued, by caller and server.
type IssueLocks = BTreeMap<(String, String), Weak<tokio::sync::Mutex<()>>>;

/// A credential issued to a caller for a server.
struct Held {
    node: NodeId,
    value: Zeroizing<String>,
    issued_ms: u64,
    expires_ms: u64,
}

/// The credentials the broker issues through the gateway.
pub struct Credentials {
    gate: Arc<Gate>,
    broker: Option<Arc<Broker>>,
    held: Mutex<Holdings>,
    /// One lock per caller and server, held while its credential is issued.
    issuing: Mutex<IssueLocks>,
    wake: Arc<Notify>,
}

impl std::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Credentials")
            .field("broker", &self.broker.is_some())
            .finish_non_exhaustive()
    }
}

/// The broker's view of the environment: the gateway's state directory, and the user's home for
/// `~` in `broker.toml`.
#[must_use]
pub fn env(home: &Path) -> Env {
    let mut env = Env::from_process();
    env.state = home.to_path_buf();
    env.project = None;
    env
}

/// The broker credentials a configuration names: per-caller server credentials and exchanges.
#[must_use]
pub fn named(config: &Config) -> Vec<String> {
    let mut names: Vec<String> = config
        .servers
        .values()
        .filter_map(|server| server.credential.as_ref()?.broker.clone())
        .chain(config.broker.exchange.iter().cloned())
        .collect();
    names.sort();
    names.dedup();
    names
}

/// Opens the broker configured in `home`, if there is one; an error if the configuration names
/// broker credentials it does not have.
///
/// # Errors
/// Fails if `broker.toml` does not parse, or is missing or lacks a credential `config` names.
pub fn open_broker(config: &Config, home: &Path) -> Result<Option<Broker>, String> {
    let names = named(config);
    let broker = Broker::open(&env(home))?;
    match &broker {
        None if !names.is_empty() => {
            return Err(format!(
                "the configuration names broker credentials ({}), but {} has no {}",
                names.join(", "),
                home.display(),
                sanitaire_broker::CONFIG_FILE
            ));
        }
        Some(broker) => {
            for name in &names {
                if !broker.config().credentials.contains_key(name) {
                    return Err(format!(
                        "the configuration names the broker credential {name}, which {} does not define",
                        sanitaire_broker::CONFIG_FILE
                    ));
                }
            }
        }
        None => {}
    }
    Ok(broker)
}

impl Credentials {
    /// The credentials of a gateway whose decisions are `gate`, issued by `broker` if there is
    /// one.
    ///
    /// # Errors
    /// Fails if the gate is unavailable.
    pub fn new(gate: Arc<Gate>, broker: Option<Broker>) -> Result<Self, String> {
        let wake = Arc::new(Notify::new());
        gate.on_revocation(wake.clone())?;
        Ok(Self {
            gate,
            broker: broker.map(Arc::new),
            held: Mutex::new(BTreeMap::new()),
            issuing: Mutex::new(BTreeMap::new()),
            wake,
        })
    }

    /// The broker, if one is configured.
    #[must_use]
    pub fn broker(&self) -> Option<Arc<Broker>> {
        self.broker.clone()
    }

    fn held(&self) -> Result<MutexGuard<'_, Holdings>, String> {
        self.held
            .lock()
            .map_err(|_| "the gateway's credentials are unavailable".to_owned())
    }

    /// The header to present upstream on `caller`'s requests to `upstream`, if the server needs
    /// one: the gateway's own credential, or the caller's from the broker, issued now if the
    /// caller has none it may still use.
    ///
    /// # Errors
    /// Fails, saying why, if the caller cannot get the credential the server needs: the gate
    /// refuses it (an exposed caller gets none) or the backend fails.
    pub async fn header(
        &self,
        upstream: &Upstream,
        caller: &str,
    ) -> Result<Option<Header>, String> {
        let Some(source) = &upstream.config.credential else {
            return Ok(None);
        };
        let Some(name) = &source.broker else {
            return Ok(upstream.credential.clone());
        };
        let header = source.header.to_ascii_lowercase();
        let key = (caller.to_owned(), upstream.name.clone());
        if let Some(value) = self.cached(&key)? {
            return Ok(Some((header, value)));
        }
        // One issue at a time for each caller and server: two calls get one credential, and a
        // slow backend holds up no other caller.
        let lock = self.issuing_lock(&key)?;
        let _issuing = lock.lock().await;
        if let Some(value) = self.cached(&key)? {
            return Ok(Some((header, value)));
        }
        let broker = self
            .broker
            .clone()
            .ok_or_else(|| "no broker is configured".to_owned())?;
        let gate = self.gate.clone();
        let request = CredentialRequest {
            credential: name.clone(),
            holder: Some(caller.to_owned()),
            parent: None,
            delegation: None,
        };
        let issued = tokio::task::spawn_blocking(move || broker.issue_in(&*gate, &request))
            .await
            .map_err(|error| error.to_string())?
            .map_err(|why| {
                format!(
                    "Sanitaire could not give {caller} its credential for {}: {why}",
                    upstream.name
                )
            })?;
        let value = Zeroizing::new(format!("{}{}", source.prefix, issued.secret.as_str()));
        if HeaderValue::from_str(&value).is_err() {
            // Unusable, so revoked at once rather than left to expire.
            let _ = self.gate.revoke_credentials(
                std::slice::from_ref(&issued.grant.node),
                "sanitaire-gateway",
            );
            return Err(format!(
                "the credential the broker issued for {} is not a valid header value",
                upstream.name
            ));
        }
        let mut held = self.held()?;
        let now = now_ms();
        held.retain(|_, held| held.expires_ms > now);
        held.insert(
            key,
            Held {
                node: NodeId(issued.grant.node.clone()),
                value: value.clone(),
                issued_ms: issued.grant.issued_ms,
                expires_ms: issued.grant.expires_ms,
            },
        );
        Ok(Some((header, value)))
    }

    fn issuing_lock(&self, key: &(String, String)) -> Result<Arc<tokio::sync::Mutex<()>>, String> {
        let mut locks = self
            .issuing
            .lock()
            .map_err(|_| "the gateway's credentials are unavailable".to_owned())?;
        if let Some(lock) = locks.get(key).and_then(Weak::upgrade) {
            return Ok(lock);
        }
        locks.retain(|_, lock| lock.strong_count() > 0);
        let lock = Arc::new(tokio::sync::Mutex::new(()));
        locks.insert(key.clone(), Arc::downgrade(&lock));
        Ok(lock)
    }

    /// The caller's credential for a server, if it has one it may still present: not about to
    /// expire, and not requested for revocation.
    fn cached(&self, key: &(String, String)) -> Result<Option<Zeroizing<String>>, String> {
        let mut held = self.held()?;
        let Some(entry) = held.get(key) else {
            return Ok(None);
        };
        let lifetime = entry.expires_ms.saturating_sub(entry.issued_ms);
        let renew = (lifetime / 4).min(RENEW_MS);
        let fresh = entry.expires_ms == u64::MAX || entry.expires_ms > now_ms() + renew;
        if fresh && !self.gate.revoked(&entry.node)? {
            return Ok(Some(entry.value.clone()));
        }
        held.remove(key);
        Ok(None)
    }

    /// Carries out the revocations the gateway's fence queues, as soon as they are queued, and
    /// retries those not verified yet, until `stop` changes.
    pub async fn revocations(self: Arc<Self>, mut stop: watch::Receiver<bool>) {
        let Some(broker) = self.broker.clone() else {
            if !self
                .gate
                .queued_revocations()
                .unwrap_or_default()
                .is_empty()
            {
                eprintln!(
                    "sanitaire gateway: credentials are queued for revocation, but no broker is configured to revoke them"
                );
            }
            return;
        };
        self.reconcile(&broker);
        loop {
            if broker.has_work(&*self.gate) {
                let (broker, gate) = (broker.clone(), self.gate.clone());
                let budget = Duration::from_millis(broker.config().budget_ms());
                match tokio::task::spawn_blocking(move || broker.cascade_in(&*gate, budget)).await {
                    Ok(report) => {
                        if let Some(notice) = notice(&report) {
                            eprintln!("{notice}");
                        }
                    }
                    Err(error) => eprintln!("sanitaire gateway: revoking failed: {error}"),
                }
            }
            tokio::select! {
                () = self.wake.notified() => {}
                () = tokio::time::sleep(RETRY) => {}
                _ = stop.changed() => break,
            }
        }
    }

    /// Queues revocations the log requests but the queue lost (the gateway stopped between writing
    /// one and the other), unless the broker has already settled them.
    fn reconcile(&self, broker: &Broker) {
        let (Ok(requested), Ok(queued)) = (
            self.gate.requested_revocations(),
            self.gate.queued_revocations(),
        ) else {
            return;
        };
        let missing: Vec<String> = requested
            .into_iter()
            .filter(|node| !queued.contains(node))
            .filter(|node| match broker.store().grant_for_node(node) {
                Ok(Some(grant)) => !grant
                    .revocation
                    .as_ref()
                    .is_some_and(sanitaire_broker::store::Revocation::settled),
                Ok(None) => false,
                Err(_) => true,
            })
            .collect();
        if let Err(error) = self.gate.queue_revocations(&missing) {
            eprintln!("sanitaire gateway: could not queue revocations: {error}");
        }
    }

    /// The credentials the broker issued through the gateway, for operators.
    #[must_use]
    pub fn status(&self) -> Value {
        let Some(broker) = &self.broker else {
            return Value::Null;
        };
        let now = now_ms();
        let grants: Vec<Value> = broker
            .store()
            .session_grants(self.gate.id())
            .iter()
            .map(|grant| {
                json!({
                    "grant": grant.id,
                    "credential": grant.credential,
                    "holder": grant.holder,
                    "status": grant.status(now),
                    "expires_ms": (grant.expires_ms != u64::MAX).then_some(grant.expires_ms),
                    "zombie_ms": grant.zombie_ms(),
                })
            })
            .collect();
        Value::Array(grants)
    }
}

/// What a revocation run did, for the gateway's log, or `None` if it did nothing.
fn notice(report: &CascadeReport) -> Option<String> {
    if report.is_empty() {
        return None;
    }
    let mut parts = Vec::new();
    if !report.verified.is_empty() {
        let slowest = report.verified.iter().map(|(_, ms)| *ms).max().unwrap_or(0);
        parts.push(format!(
            "revoked {} credential{} of fenced callers, each probed dead (slowest {:.1} s after the request)",
            report.verified.len(),
            if report.verified.len() == 1 { "" } else { "s" },
            slowest as f64 / 1000.0
        ));
    }
    if !report.pending.is_empty() {
        let pending: Vec<String> = report
            .pending
            .iter()
            .map(|(node, why)| format!("{node} ({why})"))
            .collect();
        parts.push(format!("not verified yet: {}", pending.join("; ")));
    }
    if !report.zombies.is_empty() {
        parts.push(format!(
            "still working after revocation, rotate what minted them: {}",
            report.zombies.join(", ")
        ));
    }
    if !report.rotate.is_empty() {
        parts.push(format!(
            "cannot be revoked, rotate them: {}",
            report.rotate.join(", ")
        ));
    }
    if !report.errors.is_empty() {
        parts.push(format!("errors: {}", report.errors.join("; ")));
    }
    if let Some(receipt) = &report.receipt {
        parts.push(format!("receipt: {}", receipt.display()));
    }
    Some(format!("sanitaire gateway: {}.", parts.join("; ")))
}
