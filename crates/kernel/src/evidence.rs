//! The evidence log (§10): a SHA-256 hash chain over canonical JSON, with Ed25519 checkpoints.
//!
//! - `entry_hash = SHA-256(prev_hash ‖ JCS(event))` in lowercase hex, where `prev_hash` contributes
//!   its 64 ASCII hex characters and JCS is RFC 8785 canonical JSON. The first entry's `prev_hash`
//!   is 64 zeros.
//! - A checkpoint signs `"sanitaire/v0.1/checkpoint\n" ‖ JCS({entry_hash, hlc, key_id, seq})`, so a
//!   signature cannot be replayed for another position, time or key, or for any other protocol.
//! - A receipt is signed with the same key, over `"sanitaire/v0.1/receipt\n"` and its canonical JSON.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use sanitaire_schema::{Checkpoint, Event, Hlc, LogEntry};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::KernelError;

/// `prev_hash` of the first entry.
pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Domain-separation prefix of the checkpoint signing input.
pub const CHECKPOINT_CONTEXT: &[u8] = b"sanitaire/v0.1/checkpoint\n";

/// Domain-separation prefix of the receipt signing input.
pub const RECEIPT_CONTEXT: &[u8] = b"sanitaire/v0.1/receipt\n";

/// RFC 8785 canonical JSON.
///
/// # Errors
/// Fails if the value cannot be serialized.
pub fn canonical_json<T: Serialize>(value: &T) -> Result<String, KernelError> {
    serde_json_canonicalizer::to_string(value)
        .map_err(|error| KernelError::InvalidRequest(error.to_string()))
}

/// SHA-256 of `bytes`, in lowercase hex.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// The hash of an entry holding `event`, chained to `prev_hash`.
///
/// # Errors
/// Fails if the event cannot be serialized.
pub fn entry_hash(prev_hash: &str, event: &Event) -> Result<String, KernelError> {
    let mut hasher = Sha256::new();
    hasher.update(prev_hash.as_bytes());
    hasher.update(canonical_json(event)?.as_bytes());
    Ok(hex::encode(hasher.finalize()))
}

/// An append-only, hash-chained log of events.
#[derive(Debug, Clone, Default)]
pub struct EvidenceLog {
    /// The entry before `entries`, when the kernel resumed from a snapshot and holds only the
    /// entries after it.
    base: Option<LogEntry>,
    entries: Vec<LogEntry>,
}

impl EvidenceLog {
    /// A log that continues `entries`. The caller must already have verified them with
    /// [`verify_chain`].
    pub(crate) fn continuing(entries: Vec<LogEntry>) -> Self {
        Self {
            base: None,
            entries,
        }
    }

    /// A log that continues `entries`, which follow `base`; earlier entries are not held.
    pub(crate) fn continuing_from(base: LogEntry, entries: Vec<LogEntry>) -> Self {
        Self {
            base: Some(base),
            entries,
        }
    }

    /// The sequence number the next entry gets.
    #[must_use]
    pub fn next_seq(&self) -> u64 {
        self.head().map_or(1, |head| head.seq + 1)
    }

    /// Appends `event` and returns its entry.
    ///
    /// # Errors
    /// Fails if the event cannot be serialized.
    pub fn append(&mut self, event: Event) -> Result<&LogEntry, KernelError> {
        let prev_hash = self
            .head()
            .map_or_else(|| GENESIS_HASH.to_owned(), |entry| entry.entry_hash.clone());
        let entry_hash = entry_hash(&prev_hash, &event)?;
        let seq = self.next_seq();
        self.entries.push(LogEntry {
            seq,
            prev_hash,
            entry_hash,
            event,
        });
        Ok(&self.entries[self.entries.len() - 1])
    }

    /// The entries held, in order: every entry, unless the kernel resumed from a snapshot, in
    /// which case those after the snapshot's base.
    #[must_use]
    pub fn entries(&self) -> &[LogEntry] {
        &self.entries
    }

    /// The latest entry.
    #[must_use]
    pub fn head(&self) -> Option<&LogEntry> {
        self.entries.last().or(self.base.as_ref())
    }
}

/// Checks that `entries` form an unbroken chain from the genesis hash. Returns what is wrong.
#[must_use]
pub fn verify_chain(entries: &[LogEntry]) -> Vec<String> {
    let mut problems = Vec::new();
    let mut prev = GENESIS_HASH.to_owned();
    for (position, entry) in entries.iter().enumerate() {
        let seq = position as u64 + 1;
        if entry.seq != seq {
            problems.push(format!("entry {seq}: sequence number is {}", entry.seq));
        }
        if entry.prev_hash != prev {
            problems.push(format!(
                "entry {seq}: prev_hash does not match the previous entry"
            ));
        }
        match entry_hash(&entry.prev_hash, &entry.event) {
            Ok(hash) if hash == entry.entry_hash => {}
            Ok(_) => problems.push(format!(
                "entry {seq}: entry_hash does not match its content"
            )),
            Err(error) => problems.push(format!("entry {seq}: {error}")),
        }
        prev.clone_from(&entry.entry_hash);
    }
    problems
}

/// Checks sequence numbers and that each entry names its predecessor's stored hash, without
/// recomputing any hash. This catches entries that were removed, inserted or reordered, but not
/// an entry whose content was edited in place; [`verify_chain`] catches that too, at the cost of
/// one canonical encoding and one SHA-256 per entry. Returns what is wrong.
#[must_use]
pub fn verify_links(entries: &[LogEntry]) -> Vec<String> {
    let mut problems = Vec::new();
    let mut prev = GENESIS_HASH;
    for (position, entry) in entries.iter().enumerate() {
        let seq = position as u64 + 1;
        if entry.seq != seq {
            problems.push(format!("entry {seq}: sequence number is {}", entry.seq));
        }
        if entry.prev_hash != prev {
            problems.push(format!(
                "entry {seq}: prev_hash does not match the previous entry"
            ));
        }
        prev = &entry.entry_hash;
    }
    problems
}

/// A key's identifier: `ed25519:` and the first 16 hex digits of the SHA-256 of the public key.
#[must_use]
pub fn key_id(public: &VerifyingKey) -> String {
    format!("ed25519:{}", &sha256_hex(public.as_bytes())[..16])
}

#[derive(Serialize)]
struct CheckpointBody<'a> {
    entry_hash: &'a str,
    hlc: &'a Hlc,
    key_id: &'a str,
    seq: u64,
}

fn checkpoint_message(
    seq: u64,
    entry_hash: &str,
    key_id: &str,
    hlc: &Hlc,
) -> Result<Vec<u8>, KernelError> {
    let body = canonical_json(&CheckpointBody {
        entry_hash,
        hlc,
        key_id,
        seq,
    })?;
    Ok([CHECKPOINT_CONTEXT, body.as_bytes()].concat())
}

/// Signs a checkpoint over `head` at causal time `hlc`.
///
/// # Errors
/// Fails if the signing input cannot be serialized.
pub fn sign_checkpoint(
    key: &SigningKey,
    head: &LogEntry,
    hlc: Hlc,
) -> Result<Checkpoint, KernelError> {
    let key_id = key_id(&key.verifying_key());
    let message = checkpoint_message(head.seq, &head.entry_hash, &key_id, &hlc)?;
    Ok(Checkpoint {
        seq: head.seq,
        entry_hash: head.entry_hash.clone(),
        key_id,
        signature: hex::encode(key.sign(&message).to_bytes()),
        hlc,
    })
}

/// Checks a checkpoint's signature, key and position against `entries`. Returns what is wrong.
#[must_use]
pub fn verify_checkpoint(
    checkpoint: &Checkpoint,
    entries: &[LogEntry],
    public: &VerifyingKey,
) -> Vec<String> {
    let mut problems = Vec::new();
    if checkpoint.key_id != key_id(public) {
        problems.push("checkpoint was signed with a different key".to_owned());
    }
    let covered = usize::try_from(checkpoint.seq)
        .ok()
        .and_then(|seq| seq.checked_sub(1))
        .and_then(|index| entries.get(index));
    match covered {
        Some(entry) if entry.entry_hash == checkpoint.entry_hash => {}
        Some(_) => problems.push("checkpoint hash does not match the entry it covers".to_owned()),
        None => problems.push(format!(
            "checkpoint covers missing entry {}",
            checkpoint.seq
        )),
    }
    let signature = hex::decode(&checkpoint.signature)
        .ok()
        .and_then(|bytes| Signature::from_slice(&bytes).ok());
    let message = checkpoint_message(
        checkpoint.seq,
        &checkpoint.entry_hash,
        &checkpoint.key_id,
        &checkpoint.hlc,
    );
    match (signature, message) {
        (Some(signature), Ok(message)) if public.verify(&message, &signature).is_ok() => {}
        _ => problems.push("checkpoint signature is invalid".to_owned()),
    }
    problems
}

fn receipt_message<T: Serialize>(claims: &T) -> Result<Vec<u8>, KernelError> {
    Ok([RECEIPT_CONTEXT, canonical_json(claims)?.as_bytes()].concat())
}

/// Signs everything a receipt says, and returns the signature in hex.
///
/// # Errors
/// Fails if the claims cannot be serialized.
pub fn sign_receipt<T: Serialize>(key: &SigningKey, claims: &T) -> Result<String, KernelError> {
    Ok(hex::encode(key.sign(&receipt_message(claims)?).to_bytes()))
}

/// Whether `signature`, in hex as [`sign_receipt`] writes it, is `public`'s over exactly these
/// claims of a receipt.
#[must_use]
pub fn verify_receipt<T: Serialize>(claims: &T, signature: &str, public: &VerifyingKey) -> bool {
    let signature = hex::decode(signature)
        .ok()
        .filter(|bytes| hex::encode(bytes) == signature)
        .and_then(|bytes| Signature::from_slice(&bytes).ok());
    match (signature, receipt_message(claims)) {
        (Some(signature), Ok(message)) => public.verify(&message, &signature).is_ok(),
        _ => false,
    }
}

/// HMAC-SHA256 (RFC 2104) of `message` under a 32-byte `key`.
#[must_use]
pub fn hmac_sha256(key: &[u8; 32], message: &[u8]) -> [u8; 32] {
    let mut inner = [0x36_u8; 64];
    let mut outer = [0x5c_u8; 64];
    for (position, byte) in key.iter().enumerate() {
        inner[position] ^= byte;
        outer[position] ^= byte;
    }
    let inner = Sha256::new()
        .chain_update(inner)
        .chain_update(message)
        .finalize();
    Sha256::new()
        .chain_update(outer)
        .chain_update(inner)
        .finalize()
        .into()
}

/// Derives a 32-byte key seed for `purpose` from a master seed, so one secret yields independent
/// keys for independent protocols.
#[must_use]
pub fn derive_seed(master: &[u8; 32], purpose: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"sanitaire/v0.1/key/");
    hasher.update(purpose.as_bytes());
    hasher.update(b"\n");
    hasher.update(master);
    hasher.finalize().into()
}

/// The key that signs a kernel's checkpoints and receipts, from its master seed.
#[must_use]
pub fn checkpoint_key(master: &[u8; 32]) -> SigningKey {
    SigningKey::from_bytes(&derive_seed(master, "checkpoint"))
}

/// Parses a public key from hex.
///
/// # Errors
/// Fails if the text is not 32 bytes of hex or not a valid Ed25519 point.
pub fn parse_public_key(text: &str) -> Result<VerifyingKey, KernelError> {
    let bytes: [u8; 32] = hex::decode(text)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| KernelError::Crypto("public key must be 32 bytes of hex".to_owned()))?;
    VerifyingKey::from_bytes(&bytes).map_err(|error| KernelError::Crypto(error.to_string()))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use sanitaire_schema::fixtures;

    use super::*;

    fn log() -> EvidenceLog {
        let mut log = EvidenceLog::default();
        for (_, event) in fixtures::events() {
            log.append(event).unwrap();
        }
        log
    }

    fn key() -> SigningKey {
        SigningKey::from_bytes(&derive_seed(&[7; 32], "checkpoint"))
    }

    #[test]
    fn canonical_json_sorts_keys_and_strips_whitespace() {
        let value = serde_json::json!({"b": 1, "a": [true, null, "é"]});
        assert_eq!(
            canonical_json(&value).unwrap(),
            r#"{"a":[true,null,"é"],"b":1}"#
        );
    }

    #[test]
    fn an_intact_chain_verifies_and_any_edit_breaks_it() {
        let log = log();
        assert!(verify_chain(log.entries()).is_empty());
        let mut tampered = log.entries().to_vec();
        tampered[2].event.actor.0.push('!');
        assert_eq!(verify_chain(&tampered).len(), 1);
        let mut dropped = log.entries().to_vec();
        dropped.remove(1);
        assert!(!verify_chain(&dropped).is_empty());
    }

    #[test]
    fn checkpoints_bind_position_key_and_hash() {
        let log = log();
        let key = key();
        let head = log.head().unwrap();
        let checkpoint = sign_checkpoint(&key, head, head.event.hlc.clone()).unwrap();
        assert!(verify_checkpoint(&checkpoint, log.entries(), &key.verifying_key()).is_empty());

        let mut moved = checkpoint.clone();
        moved.seq -= 1;
        assert!(!verify_checkpoint(&moved, log.entries(), &key.verifying_key()).is_empty());

        let other = SigningKey::from_bytes(&derive_seed(&[8; 32], "checkpoint"));
        assert!(!verify_checkpoint(&checkpoint, log.entries(), &other.verifying_key()).is_empty());
    }
}
