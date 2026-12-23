//! Revocation receipts, and checking them offline.
//!
//! A receipt is about one incident: one fence, or one operator's request, and the credentials it
//! asked to revoke. It carries the ledger's evidence log up to a signed checkpoint, which binds the
//! entries through the hash chain. The rest of the receipt has a signature of its own, by the same
//! key, so no part of it can be changed or taken from another receipt. A verifier needs only the
//! guard's checkpoint public key:
//! - the chain links from the first entry, and both signatures are valid;
//! - the revoked set is closed under `derives` (INV-4), and within each batch of requests each
//!   parent was requested before its children (§8.2);
//! - no agent left exposed, infected or quarantined still holds a high-sensitivity credential
//!   whose revocation was never requested (INV-1);
//! - the receipt names an incident in the log, with the cause the kernel recorded for it;
//! - each of the incident's credentials has one [`Outcome`], and only a probe that saw a
//!   credential dead counts as proof (INV-5).
//!
//! The log is whole because a cut one could not show that nothing relevant was left out. So a
//! receipt tells whoever reads it about the whole session, not only the incident.

use std::collections::{BTreeMap, BTreeSet};

use sanitaire_guard::engine::BROKER_CREDENTIALS;
use sanitaire_kernel::evidence;
use sanitaire_schema::{
    EdgeKind, EventBody, EventId, LogEntry, NodeId, NodeKind, Receipt, Seiqr, Sensitivity, Unproven,
};
use serde::{Deserialize, Serialize};

/// What the "probe" of a log or grant written before ADR-0024 starts with when none ran.
pub(crate) const NO_PROBE: &str = "none:";

/// The bundle format this build writes and reads.
pub const FORMAT: &str = "sanitaire.receipt/v2";

/// The format before [`FORMAT`], which this build refuses.
const FORMAT_V1: &str = "sanitaire.receipt/v1";

/// What a person should know before passing a receipt on.
pub const SHARING: &str = "a receipt holds the session's whole evidence log: file paths, hosts, \
issue addresses and every decision. Check that before you share it";

/// What to say of a time the clock did not measure.
pub const UNMEASURED: &str =
    "cannot be measured: the clock was set back, or a time on record is wrong";

/// A receipt with the log it rests on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Bundle {
    /// [`FORMAT`].
    pub format: String,
    /// The ledger the log belongs to: a Claude Code session's id, or `gateway:<name>`.
    pub session: String,
    /// What the log shows about one incident, and the checkpoint over the log.
    pub receipt: Receipt,
    /// The checkpoint public key, in hex. Verify against a key you trust, not this one alone.
    pub checkpoint_key: String,
    /// The log, from its first entry to the checkpoint's.
    pub entries: Vec<LogEntry>,
    /// The checkpoint key's signature over everything above but the entries, in hex. The
    /// checkpoint among it covers those.
    pub signature: String,
}

/// What a receipt's signature covers.
#[derive(Serialize)]
struct Claims<'a> {
    format: &'a str,
    session: &'a str,
    receipt: &'a Receipt,
    checkpoint_key: &'a str,
}

impl Bundle {
    fn claims(&self) -> Claims<'_> {
        Claims {
            format: &self.format,
            session: &self.session,
            receipt: &self.receipt,
            checkpoint_key: &self.checkpoint_key,
        }
    }
}

/// Reads a receipt, refusing any format but [`FORMAT`].
///
/// # Errors
/// Fails if the text is not a receipt of this format as this build writes it, or its log holds an event of a kind this
/// build does not know.
pub fn read(text: &[u8]) -> Result<Bundle, String> {
    let value: serde_json::Value =
        serde_json::from_slice(text).map_err(|error| format!("not a receipt: {error}"))?;
    let format = value["format"].as_str().unwrap_or_default();
    if let Some(problem) = format_problem(format) {
        return Err(problem);
    }
    // From the text again: a name given twice in one object is refused there, not dropped.
    let bundle: Bundle =
        serde_json::from_slice(text).map_err(|error| format!("not a {FORMAT} receipt: {error}"))?;
    // The signatures cover what was read. The text may say no more than that, such as a member of
    // a set given twice.
    if serde_json::to_value(&bundle).ok() != Some(value) {
        return Err(format!(
            "not a {FORMAT} receipt as it was written: part of it was added or rewritten"
        ));
    }
    Ok(bundle)
}

fn format_problem(format: &str) -> Option<String> {
    match format {
        FORMAT => None,
        FORMAT_V1 => Some(format!(
            "this is a {FORMAT_V1} receipt, which is no longer accepted: it could count a credential as proven dead when it had only expired. This version reads {FORMAT}"
        )),
        _ => Some(format!("format {format:?} is not {FORMAT:?}")),
    }
}

/// What became of a revocation, as the log shows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// A probe ran and saw it dead: the only outcome that is proof.
    ProvenDead,
    /// The expiry its issuer set passed, and no probe saw it dead.
    Expired,
    /// The broker issued it from a backend that cannot revoke: rotate it.
    CannotRevoke,
    /// The broker did not issue it, so nothing here revokes or probes it: rotate it.
    NotIssued,
    /// None of these yet.
    Open,
}

/// One revocation, as the log shows it. Times are those of the log's entries, so a probe may have
/// run a few seconds before the time given for it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Revoked {
    /// The credential.
    pub credential: String,
    /// The parent it was revoked with, if derived.
    pub derived_from: Option<String>,
    /// Whether the broker issued it.
    pub brokered: bool,
    /// What became of it.
    pub outcome: Outcome,
    /// When the log took the request to revoke it, in milliseconds since the Unix epoch.
    pub requested_ms: u64,
    /// When it was first asked for, if the log took the request only later. The broker says so, by its
    /// own record. All durations count from here.
    pub asked_ms: Option<u64>,
    /// The probe that saw it dead, and what it saw, if any did.
    pub verified_by: Option<(String, String)>,
    /// Milliseconds from the request to that probe. `None` also if the log's clock did not measure
    /// it, because the machine's was set back.
    pub zombie_ms: Option<u64>,
    /// How long after the request it may have worked, in milliseconds: until the first probe that
    /// saw it dead or, if it only expired, until its expiry. `None` when nothing bounds or measures
    /// it.
    pub window_ms: Option<u64>,
    /// Whether a probe after the request saw it still working.
    pub seen_live: bool,
    /// How long after the request the last such probe was, in milliseconds, if measured.
    pub seen_live_ms: Option<u64>,
    /// When its issuer said it expires, if the log says so.
    pub expires_ms: Option<u64>,
    /// It was first seen dead after it had expired, so nothing shows that the revocation itself
    /// worked.
    pub dead_after_expiry: bool,
    /// What the broker said when it closed the revocation without proof.
    pub closed: Option<String>,
}

/// Why an incident's credentials were to be revoked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Cause {
    /// The `state_changed` event the kernel recorded as the cause.
    pub event: String,
    /// The node it fenced.
    pub node: String,
    /// The compartment the node moved to.
    pub to: Seiqr,
    /// The kernel's reason.
    pub reason: String,
    /// The untrusted source the exposure started from, if the log shows one.
    pub source: Option<String>,
    /// The first agent that source exposed on the way to the node, if any.
    pub patient_zero: Option<String>,
}

/// One fence, or one operator's request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Incident {
    /// The log entry of its first request, which identifies it.
    pub seq: u64,
    /// When that was, in milliseconds since the Unix epoch.
    pub requested_ms: u64,
    /// What fenced a holder; `None` when an operator or the broker asked.
    pub cause: Option<Cause>,
    /// The credentials it asked to revoke, parents first.
    pub credentials: Vec<String>,
}

impl Incident {
    /// Its identifier in a receipt.
    #[must_use]
    pub fn id(&self, session: &str) -> String {
        format!("revocation:{session}:{}", self.seq)
    }
}

/// The verdict on a receipt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Verification {
    /// What makes the receipt invalid: no pinned key or another one, a broken chain, a signature
    /// that does not cover what it says,
    /// a revoked set not closed under `derives`, children before parents, a fenced holder keeping a
    /// credential, or a claim of the receipt that its log does not bear out.
    pub problems: Vec<String>,
    /// The signing key's identifier.
    pub key_id: String,
    /// The incident the receipt is about, if the log has it.
    pub incident: Option<Incident>,
    /// The incident's revocations, in request order.
    pub revocations: Vec<Revoked>,
    /// The incident's credentials not proven dead, whatever the reason.
    pub unverified: Vec<String>,
    /// Those of them nothing here can revoke: rotate them.
    pub rotate: Vec<String>,
    /// Revocations of other incidents in the same log that are not proven either.
    pub elsewhere: Vec<Revoked>,
    /// Agents exposed, infected or quarantined at the checkpoint.
    pub fenced: Vec<String>,
}

impl Verification {
    /// The receipt is authentic and consistent.
    #[must_use]
    pub fn valid(&self) -> bool {
        self.problems.is_empty()
    }

    /// Valid, and every credential of the incident was proven dead.
    #[must_use]
    pub fn complete(&self) -> bool {
        self.valid() && self.incident.is_some() && self.unverified.is_empty()
    }
}

struct Requested {
    seq: u64,
    wall_ms: u64,
    derived_from: Option<String>,
    /// Which batch of requests it was part of: each starts again at position 0.
    batch: usize,
}

struct Proof {
    wall_ms: u64,
    measured: bool,
    probe: String,
    observed: String,
    event: EventId,
}

struct Change {
    seq: u64,
    node: String,
    to: Seiqr,
    reason: String,
    evidence: Vec<String>,
}

struct Batch {
    seq: u64,
    wall_ms: u64,
    cause: Option<EventId>,
    credentials: Vec<String>,
}

/// Whether a compartment keeps credentials from a node.
fn is_fenced(compartment: Seiqr) -> bool {
    matches!(
        compartment,
        Seiqr::Exposed | Seiqr::Infected | Seiqr::Quarantined
    )
}

/// What a log says about revocations.
#[derive(Default)]
struct Replay {
    problems: Vec<String>,
    sensitivity: BTreeMap<String, Option<Sensitivity>>,
    kinds: BTreeMap<String, NodeKind>,
    derives: Vec<(String, String)>,
    /// Edges by the event that recorded them: their entry and where they come from.
    edges: BTreeMap<String, (u64, String)>,
    changes: Vec<Change>,
    /// Each change's position in `changes`, by event.
    changed: BTreeMap<String, usize>,
    holdings: BTreeMap<String, BTreeSet<String>>,
    requested: BTreeMap<String, Requested>,
    batches: Vec<Batch>,
    proofs: BTreeMap<String, Proof>,
    /// The entry of the last probe that saw each working, its time, and whether that was measured.
    seen_live: BTreeMap<String, (u64, u64, bool)>,
    expires: BTreeMap<String, u64>,
    /// When each node was registered.
    registered: BTreeMap<String, u64>,
    /// When a revocation was first asked for, by the broker's own record.
    asked: BTreeMap<String, u64>,
    /// The entry that closed each without proof, how, why, and whether its time was measured.
    closed: BTreeMap<String, (u64, Unproven, String, bool)>,
    /// The time of the entry before.
    clock_ms: u64,
    /// Probes by event: whether each verified, and of what.
    probes: BTreeMap<String, (bool, String)>,
}

impl Replay {
    fn of(entries: &[LogEntry]) -> Self {
        let mut replay = Self::default();
        for entry in entries {
            replay.read(entry);
        }
        replay
    }

    fn read(&mut self, entry: &LogEntry) {
        let event = &entry.event;
        let wall_ms = event.hlc.wall_ms;
        // The log's clock never goes back. While the machine's is behind it, it stands still, and
        // the times it gives say nothing. So a probe's time was measured only if the clock moved
        // on for its record. The writers leave time for that (`ops::RECORDS_APART`).
        let measured = wall_ms != self.clock_ms;
        self.clock_ms = wall_ms;
        match &event.body {
            EventBody::NodeRegistered {
                node,
                kind,
                sensitivity,
                ..
            } => {
                self.registered.entry(node.0.clone()).or_insert(wall_ms);
                self.sensitivity.insert(node.0.clone(), *sensitivity);
                self.kinds.insert(node.0.clone(), *kind);
            }
            EventBody::EdgeRecorded { from, to, kind, .. } => {
                if *kind == EdgeKind::Derives {
                    self.derives.push((from.0.clone(), to.0.clone()));
                }
                self.edges
                    .insert(event.id.0.clone(), (entry.seq, from.0.clone()));
            }
            EventBody::StateChanged {
                node,
                to,
                reason,
                evidence,
                ..
            } => {
                self.changed.insert(event.id.0.clone(), self.changes.len());
                self.changes.push(Change {
                    seq: entry.seq,
                    node: node.0.clone(),
                    to: *to,
                    reason: reason.clone(),
                    evidence: evidence.iter().map(|id| id.0.clone()).collect(),
                });
            }
            EventBody::Decision {
                subject,
                action,
                resource: Some(resource),
                verdict: sanitaire_schema::Verdict::Allow,
                ..
            } if action == "request_credential" => {
                self.holdings
                    .entry(subject.0.clone())
                    .or_default()
                    .insert(resource.0.clone());
            }
            EventBody::Released { node, .. } => {
                self.holdings.remove(&node.0);
            }
            EventBody::RevocationRequested {
                credential,
                derived_from,
                order,
                cause,
                ..
            } => self.request(
                entry,
                &credential.0,
                derived_from.as_ref(),
                *order,
                cause.as_ref(),
            ),
            EventBody::RevocationProbed {
                credential,
                probe,
                observed,
                verified,
                live,
                expires_ms,
                asked_ms,
            } => {
                self.probes
                    .insert(event.id.0.clone(), (*verified, credential.0.clone()));
                self.require_request(entry.seq, &credential.0, "probed");
                self.first_asked(&credential.0, *asked_ms);
                if let Some(expires_ms) = expires_ms {
                    self.expires.insert(credential.0.clone(), *expires_ms);
                }
                if *live {
                    self.seen_live
                        .insert(credential.0.clone(), (entry.seq, wall_ms, measured));
                }
                if *verified && *live {
                    self.problems.push(format!(
                        "entry {}: a probe says {} is both dead and working",
                        entry.seq, credential.0
                    ));
                } else if *verified && probe.starts_with(NO_PROBE) {
                    self.closed.insert(
                        credential.0.clone(),
                        (
                            entry.seq,
                            Unproven::Expired,
                            "it expired; an earlier version logged that as a probe, but none ran"
                                .to_owned(),
                            measured,
                        ),
                    );
                } else if *verified {
                    self.proofs
                        .entry(credential.0.clone())
                        .or_insert_with(|| Proof {
                            wall_ms,
                            measured,
                            probe: probe.clone(),
                            observed: observed.clone(),
                            event: event.id.clone(),
                        });
                }
            }
            EventBody::RevocationClosed {
                credential,
                outcome,
                expires_ms,
                asked_ms,
                detail,
            } => {
                self.require_request(entry.seq, &credential.0, "closed");
                self.first_asked(&credential.0, *asked_ms);
                if let Some(expires_ms) = expires_ms {
                    self.expires.insert(credential.0.clone(), *expires_ms);
                }
                if *outcome == Unproven::Expired
                    && expires_ms.is_none_or(|expires_ms| wall_ms < expires_ms)
                {
                    self.problems.push(format!(
                        "entry {}: {} is said to have expired before its expiry",
                        entry.seq, credential.0
                    ));
                    return;
                }
                self.closed.insert(
                    credential.0.clone(),
                    (entry.seq, *outcome, detail.clone(), measured),
                );
            }
            _ => {}
        }
    }

    fn first_asked(&mut self, credential: &str, asked_ms: Option<u64>) {
        if let Some(asked_ms) = asked_ms {
            self.asked.entry(credential.to_owned()).or_insert(asked_ms);
        }
    }

    fn require_request(&mut self, seq: u64, credential: &str, what: &str) {
        if !self.requested.contains_key(credential) {
            self.problems.push(format!(
                "entry {seq}: {credential} is {what} before its revocation is requested"
            ));
        }
    }

    fn request(
        &mut self,
        entry: &LogEntry,
        credential: &str,
        derived_from: Option<&NodeId>,
        order: u32,
        cause: Option<&EventId>,
    ) {
        let wall_ms = entry.event.hlc.wall_ms;
        if order == 0 || self.batches.is_empty() {
            self.batches.push(Batch {
                seq: entry.seq,
                wall_ms,
                cause: cause.cloned(),
                credentials: Vec::new(),
            });
            if let Some(cause) = cause
                && !self
                    .changed
                    .get(&cause.0)
                    .is_some_and(|&at| is_fenced(self.changes[at].to))
            {
                self.problems.push(format!(
                    "entry {}: the cause {} is not a state change that fences a node",
                    entry.seq, cause.0
                ));
            }
        }
        let batch = self.batches.len();
        let Some(current) = self.batches.last_mut() else {
            return;
        };
        if current.cause.as_ref() != cause {
            self.problems.push(format!(
                "entry {}: {credential} has another cause than the rest of its batch",
                entry.seq
            ));
        }
        if self.requested.contains_key(credential) {
            self.problems
                .push(format!("{credential} is requested twice"));
            return;
        }
        current.credentials.push(credential.to_owned());
        self.requested.insert(
            credential.to_owned(),
            Requested {
                seq: entry.seq,
                wall_ms,
                derived_from: derived_from.map(|node| node.0.clone()),
                batch,
            },
        );
    }

    /// What became of a credential whose revocation was requested.
    fn revoked(&self, credential: &str) -> Option<Revoked> {
        let request = self.requested.get(credential)?;
        let brokered = credential.starts_with(BROKER_CREDENTIALS);
        let proof = self.proofs.get(credential);
        let expires_ms = self.expires.get(credential).copied();
        let seen_live = self.seen_live.get(credential);
        // Seen working after it was closed: it is not closed any more.
        let closed = self
            .closed
            .get(credential)
            .filter(|(seq, ..)| seen_live.is_none_or(|(live, ..)| live < seq));
        let outcome = match (proof, closed) {
            (Some(_), _) => Outcome::ProvenDead,
            (None, Some((_, Unproven::Expired, ..))) => Outcome::Expired,
            (None, Some((_, Unproven::CannotRevoke, ..))) => Outcome::CannotRevoke,
            (None, None) if brokered => Outcome::Open,
            (None, None) => Outcome::NotIssued,
        };
        let asked_ms = self.asked.get(credential).copied();
        // One from before the credential was there, or after the log's own request, is wrong.
        let registered = self.registered.get(credential);
        let registered = registered.copied().unwrap_or(request.wall_ms);
        let since = asked_ms.map_or(Some(request.wall_ms), |asked_ms| {
            (registered..=request.wall_ms)
                .contains(&asked_ms)
                .then_some(asked_ms)
        });
        let after = |wall_ms: u64| since.map(|since| wall_ms.saturating_sub(since));
        let zombie_ms = proof
            .filter(|proof| proof.measured)
            .and_then(|proof| after(proof.wall_ms));
        Some(Revoked {
            credential: credential.to_owned(),
            derived_from: request.derived_from.clone(),
            brokered,
            outcome,
            requested_ms: request.wall_ms,
            asked_ms,
            verified_by: proof.map(|proof| (proof.probe.clone(), proof.observed.clone())),
            zombie_ms,
            window_ms: match outcome {
                Outcome::ProvenDead => zombie_ms,
                Outcome::Expired => expires_ms
                    .filter(|_| closed.is_some_and(|(.., measured)| *measured))
                    .and_then(after),
                _ => None,
            },
            seen_live: seen_live.is_some(),
            seen_live_ms: seen_live
                .filter(|(.., measured)| *measured)
                .and_then(|(_, wall_ms, _)| after(*wall_ms)),
            expires_ms,
            dead_after_expiry: proof
                .zip(expires_ms)
                .is_some_and(|(proof, expires_ms)| proof.wall_ms >= expires_ms),
            closed: closed
                .filter(|_| proof.is_none())
                .map(|(_, _, detail, _)| detail.clone()),
        })
    }

    fn revocations(&self, credentials: &[String]) -> Vec<Revoked> {
        credentials
            .iter()
            .filter_map(|credential| self.revoked(credential))
            .collect()
    }

    fn incident(&self, batch: &Batch) -> Incident {
        Incident {
            seq: batch.seq,
            requested_ms: batch.wall_ms,
            cause: batch.cause.as_ref().and_then(|cause| self.cause(&cause.0)),
            credentials: batch.credentials.clone(),
        }
    }

    /// The last change of `node` before entry `seq`, optionally only one to exposed.
    fn last_change(&self, node: &str, seq: u64, exposed: bool) -> Option<&Change> {
        self.changes
            .iter()
            .rev()
            .filter(|change| change.seq < seq && change.node == node)
            .find(|change| !exposed || change.to == Seiqr::Exposed)
    }

    /// The state change `event`, followed back along the edges that carried the exposure to the
    /// source nothing had exposed.
    fn cause(&self, event: &str) -> Option<Cause> {
        let fence = &self.changes[*self.changed.get(event)?];
        let mut source = None;
        let mut patient_zero = None;
        let mut change = Some(fence);
        while let Some(current) = change {
            // Infected or quarantined: it was exposed earlier, if at all.
            let Some(exposure) = (if current.to == Seiqr::Exposed {
                Some(current)
            } else {
                self.last_change(&current.node, current.seq, true)
            }) else {
                break;
            };
            if self.kinds.get(&exposure.node) == Some(&NodeKind::Agent) {
                patient_zero = Some(exposure.node.clone());
            }
            let Some((seq, from)) = exposure.evidence.iter().find_map(|id| self.edges.get(id))
            else {
                break;
            };
            source = Some(from.clone());
            // Each step goes back to an earlier entry, so this ends.
            change = self
                .last_change(from, (*seq).min(exposure.seq), false)
                .filter(|change| is_fenced(change.to));
        }
        Some(Cause {
            event: event.to_owned(),
            node: fence.node.clone(),
            to: fence.to,
            reason: fence.reason.clone(),
            source,
            patient_zero,
        })
    }

    /// Nodes other than credentials that are exposed, infected or quarantined at the end.
    fn fenced(&self) -> Vec<String> {
        let mut compartments: BTreeMap<&str, Seiqr> = BTreeMap::new();
        for change in &self.changes {
            compartments.insert(&change.node, change.to);
        }
        compartments
            .into_iter()
            .filter(|(node, compartment)| {
                is_fenced(*compartment) && self.kinds.get(*node) != Some(&NodeKind::Credential)
            })
            .map(|(node, _)| node.to_owned())
            .collect()
    }

    /// The probes that proved an incident's credentials dead, in request order.
    fn proving(&self, credentials: &[String]) -> Vec<EventId> {
        credentials
            .iter()
            .filter_map(|credential| self.proofs.get(credential))
            .map(|proof| proof.event.clone())
            .collect()
    }

    /// Checks the order and the closure of the revoked set, and that no fenced holder was missed.
    fn check_invariants(&mut self) {
        for (parent, child) in &self.derives {
            let Some(parent_request) = self.requested.get(parent) else {
                continue;
            };
            match self.requested.get(child) {
                None => self.problems.push(format!(
                    "{child} was derived from {parent}, which was revoked, but was never revoked itself (INV-4)"
                )),
                // Across batches a child may come first: its own holder was fenced earlier.
                Some(child_request)
                    if child_request.batch == parent_request.batch
                        && child_request.seq < parent_request.seq =>
                {
                    self.problems.push(format!(
                        "{child} was requested before its parent {parent} in the same batch (§8.2)"
                    ));
                }
                Some(_) => {}
            }
        }
        for holder in self.fenced() {
            for credential in self.holdings.get(&holder).into_iter().flatten() {
                let high = self
                    .sensitivity
                    .get(credential)
                    .copied()
                    .flatten()
                    .is_none_or(|level| level == Sensitivity::High);
                if high && !self.requested.contains_key(credential) {
                    self.problems.push(format!(
                        "{holder} is fenced but still holds {credential}, whose revocation was never requested (INV-1)"
                    ));
                }
            }
        }
    }
}

/// Every revocation a log requests, in request order, and what became of each.
#[must_use]
pub fn revocations(entries: &[LogEntry]) -> Vec<Revoked> {
    let replay = Replay::of(entries);
    replay
        .batches
        .iter()
        .flat_map(|batch| replay.revocations(&batch.credentials))
        .collect()
}

/// Every incident in a log, oldest first.
#[must_use]
pub fn incidents(entries: &[LogEntry]) -> Vec<Incident> {
    let replay = Replay::of(entries);
    replay
        .batches
        .iter()
        .map(|batch| replay.incident(batch))
        .collect()
}

/// Checks a receipt using nothing but its contents and the pinned checkpoint key, in hex, as
/// `sanitaire guard key` prints it. Without a pin the receipt is not valid: anyone can sign a log
/// with a key of their own.
#[must_use]
pub fn verify(bundle: &Bundle, pinned: Option<&str>) -> Verification {
    let receipt = &bundle.receipt;
    let checkpoint = &receipt.checkpoint;
    let mut problems: Vec<String> = format_problem(&bundle.format).into_iter().collect();
    let key = evidence::parse_public_key(&bundle.checkpoint_key);
    let key_id = key.as_ref().map(evidence::key_id).unwrap_or_default();
    // Who signed it is the point: without a trusted key, a forger could re-sign a doctored log
    // with a key of their own. Only the whole key counts as a pin; its identifier is a 64-bit hash.
    match (&key, pinned.map(|pinned| hex::decode(pinned.trim()))) {
        (Err(error), _) => problems.push(format!("the checkpoint key does not parse: {error}")),
        (Ok(_), None) => problems.push(format!(
            "no trusted key was given: pass the guard's checkpoint key (`sanitaire guard key`) to show who signed it; this receipt names {key_id}"
        )),
        (Ok(_), Some(Ok(pinned))) if pinned.len() == 32 => {
            if Some(pinned) != hex::decode(&bundle.checkpoint_key).ok() {
                problems.push(format!(
                    "the receipt is signed by {key_id}, not by the pinned key"
                ));
            }
        }
        (Ok(_), Some(_)) => problems.push(
            "pin the whole key (64 hex digits, as `sanitaire guard key` prints it): an identifier is a 64-bit hash, not a key"
                .to_owned(),
        ),
    }
    let entries = &bundle.entries;
    if entries.first().is_none_or(|first| first.seq != 1) {
        problems.push("the log must start at its first entry".to_owned());
    }
    problems.extend(evidence::verify_chain(entries));
    let episode = crate::ledger::episode(&bundle.session);
    if let Some(other) = entries.iter().find(|entry| entry.event.episode != episode) {
        problems.push(format!(
            "the receipt names session {}, but entry {} is from {}",
            bundle.session, other.seq, other.event.episode
        ));
    }
    if entries.last().map(|last| last.seq) != Some(checkpoint.seq) {
        problems.push(format!(
            "the checkpoint covers entry {}, but the log ends at {}",
            checkpoint.seq,
            entries.last().map_or(0, |last| last.seq)
        ));
    }
    if let Ok(key) = &key {
        problems.extend(evidence::verify_checkpoint(checkpoint, entries, key));
        if !evidence::verify_receipt(&bundle.claims(), &bundle.signature, key) {
            problems.push(
                "the receipt's own signature is invalid: it was changed after it was signed"
                    .to_owned(),
            );
        }
    }

    let mut replay = Replay::of(entries);
    replay.check_invariants();
    problems.append(&mut replay.problems);

    // What the receipt says about its incident must be what the log says.
    let fenced = replay.fenced();
    if receipt.exposed.iter().map(|node| &node.0).ne(&fenced) {
        problems.push("the receipt's exposed set is not the log's".to_owned());
    }
    let incident = replay
        .batches
        .iter()
        .map(|batch| replay.incident(batch))
        .find(|incident| incident.id(&bundle.session) == receipt.incident);
    match &incident {
        None => problems.push(format!(
            "the receipt is about {}, which is not in its log",
            receipt.incident
        )),
        Some(incident) => {
            let patient_zero = incident
                .cause
                .as_ref()
                .and_then(|cause| cause.patient_zero.as_ref());
            if receipt.patient_zero.as_ref().map(|node| &node.0) != patient_zero {
                problems.push(format!(
                    "the receipt names {} as patient zero, but its log shows {}",
                    receipt
                        .patient_zero
                        .as_ref()
                        .map_or("nobody", |node| &node.0),
                    patient_zero.map_or("nobody", String::as_str)
                ));
            }
            for id in &receipt.probes {
                match replay.probes.get(&id.0) {
                    None => problems.push(format!("probe {} is not in the log", id.0)),
                    Some((false, credential)) => problems.push(format!(
                        "probe {} of {credential} did not verify its revocation",
                        id.0
                    )),
                    Some((true, credential)) if !incident.credentials.contains(credential) => {
                        problems.push(format!(
                            "probe {} is of {credential}, which is not part of the incident",
                            id.0
                        ));
                    }
                    Some((true, _)) => {}
                }
            }
        }
    }

    let own: &[String] = incident
        .as_ref()
        .map_or(&[], |incident| incident.credentials.as_slice());
    let revocations = replay.revocations(own);
    let unproven = |revoked: &&Revoked| revoked.outcome != Outcome::ProvenDead;
    let unverified = revocations
        .iter()
        .filter(unproven)
        .map(|revoked| revoked.credential.clone())
        .collect();
    let rotate = revocations
        .iter()
        .filter(|revoked| matches!(revoked.outcome, Outcome::CannotRevoke | Outcome::NotIssued))
        .map(|revoked| revoked.credential.clone())
        .collect();
    let elsewhere = replay
        .batches
        .iter()
        .flat_map(|batch| replay.revocations(&batch.credentials))
        .filter(|revoked| !own.contains(&revoked.credential))
        .filter(|revoked| unproven(&revoked))
        .collect();
    Verification {
        problems,
        key_id,
        incident,
        revocations,
        unverified,
        rotate,
        elsewhere,
        fenced,
    }
}

/// The receipt for one incident in a ledger's sealed log, signed with the key from `key_seed`: the
/// master seed, in hex, of the kernel that sealed the log.
///
/// # Errors
/// Fails if the seed is not the one whose key sealed the log.
pub fn build(
    session: &str,
    sealed: sanitaire_guard::ops::SealedLog,
    incident: &Incident,
    key_seed: &str,
) -> Result<Bundle, String> {
    let seed: [u8; 32] = hex::decode(key_seed.trim())
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| "the key seed is not 32 bytes of hex".to_owned())?;
    let key = evidence::checkpoint_key(&seed);
    if hex::encode(key.verifying_key().as_bytes()) != sealed.checkpoint_key {
        return Err(
            "the log was sealed with another key than the one receipts are signed with".to_owned(),
        );
    }
    let replay = Replay::of(&sealed.entries);
    let mut bundle = Bundle {
        format: FORMAT.to_owned(),
        session: session.to_owned(),
        receipt: Receipt {
            incident: incident.id(session),
            patient_zero: incident
                .cause
                .as_ref()
                .and_then(|cause| cause.patient_zero.clone())
                .map(NodeId),
            exposed: replay.fenced().into_iter().map(NodeId).collect(),
            cut: Vec::new(),
            actions: Vec::new(),
            probes: replay.proving(&incident.credentials),
            policy_hash: sealed.policy_hash,
            checkpoint: sealed.checkpoint,
        },
        checkpoint_key: sealed.checkpoint_key,
        entries: sealed.entries,
        signature: String::new(),
    };
    bundle.signature =
        evidence::sign_receipt(&key, &bundle.claims()).map_err(|error| error.to_string())?;
    Ok(bundle)
}
