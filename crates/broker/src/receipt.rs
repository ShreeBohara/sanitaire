//! Revocation receipts, and checking them offline.
//!
//! A receipt is a session's evidence log up to a signed checkpoint, with a [`Receipt`] naming
//! the probes that verified each revocation. Everything it claims can be recomputed from the
//! entries, and the entries are bound to the signature through the hash chain, so a verifier
//! needs only the guard's checkpoint public key:
//! - the chain links from the first entry, and the checkpoint signature is valid;
//! - the revoked set is closed under `derives` (INV-4), and within each batch of requests each
//!   parent was requested before its children (§8.2);
//! - no agent left exposed, infected or quarantined still holds a high-sensitivity credential
//!   whose revocation was never requested (INV-1);
//! - every revocation of a credential the broker issued has a probe that saw it dead (INV-5).
//!
//! Credentials the session held that the broker did not issue (a key file, a token it read) are
//! listed for the user to rotate: nobody probed them.

use std::collections::{BTreeMap, BTreeSet};

use sanitaire_guard::engine::BROKER_CREDENTIALS;
use sanitaire_kernel::evidence;
use sanitaire_schema::{
    EdgeKind, EventBody, EventId, LogEntry, NodeId, NodeKind, Receipt, Seiqr, Sensitivity,
};
use serde::{Deserialize, Serialize};

/// The bundle format this build writes and reads.
pub const FORMAT: &str = "sanitaire.receipt/v1";

/// A receipt with the log it rests on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Bundle {
    /// [`FORMAT`].
    pub format: String,
    /// The ledger the log belongs to: a Claude Code session's id, or `gateway:<name>`.
    pub session: String,
    /// What the log shows, and the checkpoint over it.
    pub receipt: Receipt,
    /// The checkpoint public key, in hex. Verify against a key you trust, not this one alone.
    pub checkpoint_key: String,
    /// The log, from its first entry to the checkpoint's.
    pub entries: Vec<LogEntry>,
}

/// One revocation, as the log shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Revoked {
    /// The credential.
    pub credential: String,
    /// The parent it was revoked with, if derived.
    pub derived_from: Option<String>,
    /// Whether the broker issued it.
    pub brokered: bool,
    /// The probe that saw it dead, and what it saw, if any did.
    pub verified_by: Option<(String, String)>,
    /// Milliseconds from the request to that probe.
    pub zombie_ms: Option<u64>,
}

/// The verdict on a receipt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Verification {
    /// What makes the receipt invalid: no pinned key or another one, a broken chain or signature,
    /// a revoked set not closed under `derives`, children before parents, a fenced holder keeping a
    /// credential, or a probe the receipt names that does not exist or did not verify.
    pub problems: Vec<String>,
    /// The signing key's identifier.
    pub key_id: String,
    /// Every revocation in the log, in request order.
    pub revocations: Vec<Revoked>,
    /// Brokered credentials whose revocation no probe has verified.
    pub unverified: Vec<String>,
    /// Requested revocations of credentials the broker did not issue: rotate them.
    pub rotate: Vec<String>,
    /// Agents exposed, infected or quarantined at the checkpoint.
    pub fenced: Vec<String>,
}

impl Verification {
    /// The receipt is authentic and consistent.
    #[must_use]
    pub fn valid(&self) -> bool {
        self.problems.is_empty()
    }

    /// Valid, and every brokered revocation is verified.
    #[must_use]
    pub fn complete(&self) -> bool {
        self.valid() && self.unverified.is_empty()
    }
}

#[derive(Default)]
struct Requested {
    seq: u64,
    wall_ms: u64,
    derived_from: Option<String>,
    /// Which batch of requests it was part of: each starts again at position 0.
    batch: usize,
}

/// Checks a receipt using nothing but its contents and the pinned checkpoint key, in hex, as
/// `sanitaire guard key` prints it. Without a pin the receipt is not valid: anyone can sign a log
/// with a key of their own.
#[must_use]
pub fn verify(bundle: &Bundle, pinned: Option<&str>) -> Verification {
    let receipt = &bundle.receipt;
    let checkpoint = &receipt.checkpoint;
    let mut problems = Vec::new();
    if bundle.format != FORMAT {
        problems.push(format!("format {:?} is not {FORMAT:?}", bundle.format));
    }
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
    if entries.last().map(|last| last.seq) != Some(checkpoint.seq) {
        problems.push(format!(
            "the checkpoint covers entry {}, but the log ends at {}",
            checkpoint.seq,
            entries.last().map_or(0, |last| last.seq)
        ));
    }
    if let Ok(key) = &key {
        problems.extend(evidence::verify_checkpoint(checkpoint, entries, key));
    }

    // Replay what the receipt's claims rest on.
    let mut sensitivity: BTreeMap<String, Option<Sensitivity>> = BTreeMap::new();
    let mut kinds: BTreeMap<String, NodeKind> = BTreeMap::new();
    let mut derives: Vec<(String, String)> = Vec::new();
    let mut compartments: BTreeMap<String, Seiqr> = BTreeMap::new();
    let mut holdings: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut requested: BTreeMap<String, Requested> = BTreeMap::new();
    let mut order: Vec<String> = Vec::new();
    let mut verified: BTreeMap<String, (u64, u64, String, String, EventId)> = BTreeMap::new();
    let mut events: BTreeMap<String, (bool, String)> = BTreeMap::new();
    let mut batch = 0;
    for entry in entries {
        let event = &entry.event;
        match &event.body {
            EventBody::NodeRegistered {
                node,
                kind,
                sensitivity: level,
                ..
            } => {
                sensitivity.insert(node.0.clone(), *level);
                kinds.insert(node.0.clone(), *kind);
            }
            EventBody::EdgeRecorded {
                from,
                to,
                kind: EdgeKind::Derives,
                ..
            } => derives.push((from.0.clone(), to.0.clone())),
            EventBody::StateChanged { node, to, .. } => {
                compartments.insert(node.0.clone(), *to);
            }
            EventBody::Decision {
                subject,
                action,
                resource: Some(resource),
                verdict: sanitaire_schema::Verdict::Allow,
                ..
            } if action == "request_credential" => {
                holdings
                    .entry(subject.0.clone())
                    .or_default()
                    .insert(resource.0.clone());
            }
            EventBody::Released { node, .. } => {
                holdings.remove(&node.0);
            }
            EventBody::RevocationRequested {
                credential,
                derived_from,
                order: position,
                ..
            } => {
                if *position == 0 {
                    batch += 1;
                }
                if requested.contains_key(&credential.0) {
                    problems.push(format!("{} is requested twice", credential.0));
                    continue;
                }
                order.push(credential.0.clone());
                requested.insert(
                    credential.0.clone(),
                    Requested {
                        seq: entry.seq,
                        wall_ms: event.hlc.wall_ms,
                        derived_from: derived_from.as_ref().map(|node| node.0.clone()),
                        batch,
                    },
                );
            }
            EventBody::RevocationProbed {
                credential,
                probe,
                observed,
                verified: true,
            } => {
                events.insert(event.id.0.clone(), (true, credential.0.clone()));
                match requested.get(&credential.0) {
                    None => problems.push(format!(
                        "entry {}: {} is probed before its revocation is requested",
                        entry.seq, credential.0
                    )),
                    Some(_) => {
                        verified.entry(credential.0.clone()).or_insert((
                            entry.seq,
                            event.hlc.wall_ms,
                            probe.clone(),
                            observed.clone(),
                            event.id.clone(),
                        ));
                    }
                }
            }
            EventBody::RevocationProbed { credential, .. } => {
                events.insert(event.id.0.clone(), (false, credential.0.clone()));
            }
            _ => {}
        }
    }

    for id in &receipt.probes {
        match events.get(&id.0) {
            Some((true, _)) => {}
            Some((false, credential)) => problems.push(format!(
                "probe {} of {credential} did not verify its revocation",
                id.0
            )),
            None => problems.push(format!("probe {} is not in the log", id.0)),
        }
    }

    for (parent, child) in &derives {
        let Some(parent_request) = requested.get(parent) else {
            continue;
        };
        match requested.get(child) {
            None => problems.push(format!(
                "{child} was derived from {parent}, which was revoked, but was never revoked itself (INV-4)"
            )),
            // Across batches a child may come first: its own holder was fenced earlier.
            Some(child_request)
                if child_request.batch == parent_request.batch
                    && child_request.seq < parent_request.seq =>
            {
                problems.push(format!(
                    "{child} was requested before its parent {parent} in the same batch (§8.2)"
                ));
            }
            Some(_) => {}
        }
    }

    let fenced: Vec<String> = compartments
        .iter()
        .filter(|(node, compartment)| {
            matches!(
                compartment,
                Seiqr::Exposed | Seiqr::Infected | Seiqr::Quarantined
            ) && kinds.get(*node) != Some(&NodeKind::Credential)
        })
        .map(|(node, _)| node.clone())
        .collect();
    for holder in &fenced {
        for credential in holdings.get(holder).into_iter().flatten() {
            let high = sensitivity
                .get(credential)
                .copied()
                .flatten()
                .is_none_or(|level| level == Sensitivity::High);
            if high && !requested.contains_key(credential) {
                problems.push(format!(
                    "{holder} is fenced but still holds {credential}, whose revocation was never requested (INV-1)"
                ));
            }
        }
    }

    let mut unverified = Vec::new();
    let mut rotate = Vec::new();
    let revocations = order
        .iter()
        .map(|credential| {
            let request = &requested[credential];
            let brokered = credential.starts_with(BROKER_CREDENTIALS);
            let proof = verified.get(credential);
            if proof.is_none() {
                if brokered {
                    unverified.push(credential.clone());
                } else {
                    rotate.push(credential.clone());
                }
            }
            Revoked {
                credential: credential.clone(),
                derived_from: request.derived_from.clone(),
                brokered,
                verified_by: proof
                    .map(|(_, _, probe, observed, _)| (probe.clone(), observed.clone())),
                zombie_ms: proof.map(|(_, wall_ms, ..)| wall_ms.saturating_sub(request.wall_ms)),
            }
        })
        .collect();
    Verification {
        problems,
        key_id,
        revocations,
        unverified,
        rotate,
        fenced,
    }
}

/// The receipt for a sealed session log: the agents fenced in it, and the probes that verified
/// each brokered revocation.
#[must_use]
pub fn build(session: &str, sealed: sanitaire_guard::ops::SealedLog) -> Bundle {
    build_for(
        session,
        sealed,
        sanitaire_guard::engine::main_agent(session),
    )
}

/// The receipt for any ledger's sealed log ([`build`] for a session), naming `fallback` as
/// patient zero if no agent in the log was fenced.
#[must_use]
pub fn build_for(
    ledger: &str,
    sealed: sanitaire_guard::ops::SealedLog,
    fallback: String,
) -> Bundle {
    let session = ledger;
    let mut compartments: BTreeMap<String, Seiqr> = BTreeMap::new();
    let mut first_fenced: Option<String> = None;
    let mut verified: BTreeMap<String, EventId> = BTreeMap::new();
    for entry in &sealed.entries {
        match &entry.event.body {
            EventBody::StateChanged { node, to, .. } => {
                compartments.insert(node.0.clone(), *to);
                if first_fenced.is_none()
                    && matches!(to, Seiqr::Exposed | Seiqr::Infected | Seiqr::Quarantined)
                {
                    first_fenced = Some(node.0.clone());
                }
            }
            EventBody::RevocationProbed {
                credential,
                verified: true,
                ..
            } if credential.0.starts_with(BROKER_CREDENTIALS) => {
                verified
                    .entry(credential.0.clone())
                    .or_insert_with(|| entry.event.id.clone());
            }
            _ => {}
        }
    }
    let exposed = compartments
        .iter()
        .filter(|(_, compartment)| {
            matches!(
                compartment,
                Seiqr::Exposed | Seiqr::Infected | Seiqr::Quarantined
            )
        })
        .map(|(node, _)| NodeId(node.clone()))
        .collect();
    let seq = sealed.checkpoint.seq;
    Bundle {
        format: FORMAT.to_owned(),
        session: session.to_owned(),
        receipt: Receipt {
            incident: format!("revocation:{session}:{seq}"),
            patient_zero: NodeId(first_fenced.unwrap_or(fallback)),
            exposed,
            cut: Vec::new(),
            actions: Vec::new(),
            probes: verified.into_values().collect(),
            policy_hash: sealed.policy_hash,
            checkpoint: sealed.checkpoint,
        },
        checkpoint_key: sealed.checkpoint_key,
        entries: sealed.entries,
    }
}
