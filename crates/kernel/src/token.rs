//! Provenance tokens (§5.4): labels that travel with data across process boundaries.
//!
//! A token is a Biscuit. The minting kernel writes the label into the authority block, signed with
//! its token key. A kernel that forwards the data appends its own label facts as a third-party
//! block signed with *its* key. Biscuit blocks are append-only, so nobody can remove a fact
//! without invalidating the token.
//!
//! Verification reads facts only from the authority block and from third-party blocks signed by
//! trusted kernels. Anyone holding a token can append ordinary blocks; those are ignored. Ignoring
//! them is safe: the label facts that matter cannot be removed, and an appended block could only
//! have added restrictions or, worse, forged endorsements.

use std::cell::Cell;
use std::time::Duration;

use biscuit_auth::{
    Algorithm, AuthorizerBuilder, AuthorizerLimits, Biscuit, BlockBuilder, KeyPair, PrivateKey,
    builder::{Fact, fact, int, string},
    error,
};
use sanitaire_schema::{Confidentiality, Endorsement, Hlc, Integrity, Label, NodeId, TokenFacts};
use sha2::{Digest, Sha256};

use crate::KernelError;

/// A token public key (re-exported so callers need not depend on `biscuit-auth`).
pub use biscuit_auth::PublicKey;

/// Wall-clock backstop for the Datalog queries that read a token. Tokens carrying rules or checks
/// are refused before any Datalog runs (see `facts_only`), so all that runs is the kernel's own
/// single-predicate queries over at most a thousand facts, which the fact and iteration limits
/// bound. The clock only guards against a stalled process. Tighter budgets made verification fail
/// spuriously on a loaded machine or under WebAssembly: Biscuit's default of 1 ms, and 20 ms while
/// the whole test suite ran beside a binding build. Whether data is trusted should depend on the
/// token, not on what else the machine is doing.
pub const VERIFY_TIME_LIMIT: Duration = Duration::from_millis(250);

/// Most facts one block may carry. Biscuit refuses to evaluate more than 1,000 facts, so a label
/// that would not fit is rejected when the token is minted, not when someone tries to verify it.
pub const MAX_BLOCK_FACTS: usize = 900;

/// Most blocks a token may have: its authority block and one per forwarding hop.
pub const MAX_BLOCKS: usize = crate::blocks::MAX_BLOCKS;

pub(crate) fn crypto(error: impl std::fmt::Display) -> KernelError {
    KernelError::Crypto(error.to_string())
}

/// A token key pair from a 32-byte seed.
///
/// # Errors
/// Fails if the seed is not a valid Ed25519 private key (any 32 bytes are).
pub fn keypair_from_seed(seed: &[u8; 32]) -> Result<KeyPair, KernelError> {
    let private = PrivateKey::from_bytes(seed, Algorithm::Ed25519).map_err(crypto)?;
    Ok(KeyPair::from(&private))
}

/// Parses a token public key from hex.
///
/// # Errors
/// Fails if the text is not a valid Ed25519 public key in hex.
pub fn parse_public_key(text: &str) -> Result<PublicKey, KernelError> {
    PublicKey::from_bytes_hex(text, Algorithm::Ed25519).map_err(crypto)
}

/// A short hint, derived from the root public key, that tells a verifier which key to try.
pub(crate) fn root_key_id(public: &PublicKey) -> u32 {
    let digest = Sha256::digest(public.to_bytes());
    u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]])
}

pub(crate) fn wide(value: u64) -> Result<i64, KernelError> {
    i64::try_from(value).map_err(|_| KernelError::InvalidRequest("timestamp out of range".into()))
}

pub(crate) fn hlc_terms(name: &str, hlc: &Hlc) -> Result<Fact, KernelError> {
    Ok(fact(
        name,
        &[
            int(wide(hlc.wall_ms)?),
            int(i64::from(hlc.logical)),
            string(&hlc.node),
        ],
    ))
}

fn label_facts(label: &Label) -> Result<Vec<Fact>, KernelError> {
    let integrity = match label.integrity {
        Integrity::Trusted => "trusted",
        Integrity::Untrusted => "untrusted",
    };
    let confidentiality = match label.confidentiality {
        Confidentiality::Public => "public",
        Confidentiality::Internal => "internal",
        Confidentiality::Secret => "secret",
    };
    let mut facts = vec![
        fact("integrity", &[string(integrity)]),
        fact("confidentiality", &[string(confidentiality)]),
    ];
    for origin in &label.origins {
        facts.push(fact("origin", &[string(&origin.0)]));
    }
    let size = 5
        + label.origins.len()
        + label
            .endorsements
            .iter()
            .map(|endorsement| 1 + endorsement.fields.len())
            .sum::<usize>();
    if size > MAX_BLOCK_FACTS {
        return Err(KernelError::InvalidRequest(format!(
            "label needs {size} token facts; at most {MAX_BLOCK_FACTS} fit in one block"
        )));
    }
    for endorsement in &label.endorsements {
        facts.push(fact(
            "endorsement",
            &[
                string(&endorsement.id),
                string(&endorsement.sink),
                string(&endorsement.validator),
                int(wide(endorsement.expires.wall_ms)?),
                int(i64::from(endorsement.expires.logical)),
                string(&endorsement.expires.node),
            ],
        ));
        for field in &endorsement.fields {
            facts.push(fact(
                "endorsed_field",
                &[string(&endorsement.id), string(field)],
            ));
        }
    }
    Ok(facts)
}

/// Mints a token saying that data from `subject`, labeled `label`, left this kernel at `hlc`.
///
/// # Errors
/// Fails if the token cannot be built.
pub fn mint(
    key: &KeyPair,
    subject: &NodeId,
    label: &Label,
    hlc: &Hlc,
) -> Result<String, KernelError> {
    let mut builder = Biscuit::builder()
        .root_key_id(root_key_id(&key.public()))
        .fact(fact("spec", &[string("0.1")]))
        .map_err(crypto)?
        .fact(fact("subject", &[string(&subject.0)]))
        .map_err(crypto)?
        .fact(hlc_terms("hlc", hlc)?)
        .map_err(crypto)?;
    for label_fact in label_facts(label)? {
        builder = builder.fact(label_fact).map_err(crypto)?;
    }
    builder
        .build(key)
        .map_err(crypto)?
        .to_base64()
        .map_err(crypto)
}

/// Parses and verifies a token's signatures against the trusted root keys. Returns the token and
/// the root key that verified it.
pub(crate) fn open(token: &str, roots: &[PublicKey]) -> Result<(Biscuit, PublicKey), KernelError> {
    let chosen = Cell::new(None);
    let biscuit = Biscuit::from_base64(token, |hint: Option<u32>| {
        let key = roots
            .iter()
            .find(|root| Some(root_key_id(root)) == hint)
            .copied()
            .ok_or(error::Format::UnknownPublicKey)?;
        chosen.set(Some(key));
        Ok(key)
    })
    .map_err(crypto)?;
    let root = chosen
        .get()
        .ok_or_else(|| KernelError::Crypto("no root key was chosen".to_owned()))?;
    Ok((biscuit, root))
}

/// Refuses a token any of whose blocks carries rules or checks, or that has more than
/// [`MAX_BLOCKS`] blocks. Kernels write only facts. Building an authorizer runs every block's
/// rules, so without this check anyone holding a token could append a block whose Datalog burns
/// the verification budget on every call. Blocks are read from their protobuf encoding: Biscuit
/// prints names and strings without escaping them, so a rule can be named to print as a fact.
fn facts_only(biscuit: &Biscuit) -> Result<(), KernelError> {
    crate::blocks::read(biscuit).map(|_| ())
}

/// Appends a third-party block for a forwarding hop: this kernel's label facts and causal time,
/// signed with its token key.
///
/// # Errors
/// Fails if the token does not verify against `roots` or the block cannot be built.
pub fn append_hop(
    token: &str,
    roots: &[PublicKey],
    key: &KeyPair,
    label: &Label,
    hlc: &Hlc,
) -> Result<String, KernelError> {
    let (biscuit, _) = open(token, roots)?;
    let mut block = BlockBuilder::new()
        .fact(hlc_terms("hop", hlc)?)
        .map_err(crypto)?;
    for label_fact in label_facts(label)? {
        block = block.fact(label_fact).map_err(crypto)?;
    }
    let response = biscuit
        .third_party_request()
        .map_err(crypto)?
        .create_block(&key.private(), block)
        .map_err(crypto)?;
    biscuit
        .append_third_party(key.public(), response)
        .map_err(crypto)?
        .to_base64()
        .map_err(crypto)
}

/// Verifies a token and returns the facts it carries. `roots` are the keys a token may be minted
/// with; `trusted` are the keys whose third-party blocks count (normally the same set).
///
/// A token with no integrity fact is untrusted and one with no confidentiality fact is secret:
/// missing provenance never makes data more trusted (G3).
///
/// # Errors
/// Fails if a signature is invalid, the root key is not trusted, or the authority block is
/// malformed.
pub fn verify(
    token: &str,
    roots: &[PublicKey],
    trusted: &[PublicKey],
) -> Result<TokenFacts, KernelError> {
    let (biscuit, root) = open(token, roots)?;
    facts_only(&biscuit)?;
    if crate::blocks::read(&biscuit)?[0]
        .facts
        .iter()
        .any(|fact| fact.name == "delegation")
    {
        return Err(KernelError::Crypto(
            "the token is a delegation token, not a provenance token".to_owned(),
        ));
    }
    let limits = AuthorizerLimits {
        max_time: VERIFY_TIME_LIMIT,
        ..AuthorizerLimits::default()
    };
    let mut authorizer = AuthorizerBuilder::new()
        .set_limits(limits)
        .build(&biscuit)
        .map_err(crypto)?;
    let mut scope = String::from("trusting authority");
    for key in trusted {
        scope.push_str(&format!(", ed25519/{}", key.to_bytes_hex()));
    }

    let subjects: Vec<(String,)> = authorizer
        .query("subject($s) <- subject($s) trusting authority")
        .map_err(crypto)?;
    let [(subject,)] = subjects.as_slice() else {
        return Err(KernelError::Crypto(
            "token must name exactly one subject".to_owned(),
        ));
    };
    let stamps: Vec<(i64, i64, String)> = authorizer
        .query("hlc($w, $l, $n) <- hlc($w, $l, $n) trusting authority")
        .map_err(crypto)?;
    let [(wall_ms, logical, node)] = stamps.as_slice() else {
        return Err(KernelError::Crypto(
            "token must carry exactly one timestamp".to_owned(),
        ));
    };
    let hlc = Hlc {
        wall_ms: u64::try_from(*wall_ms).map_err(crypto)?,
        logical: u32::try_from(*logical).map_err(crypto)?,
        node: node.clone(),
    };

    let integrities: Vec<(String,)> = authorizer
        .query(format!("integrity($i) <- integrity($i) {scope}").as_str())
        .map_err(crypto)?;
    let integrity =
        if !integrities.is_empty() && integrities.iter().all(|(value,)| value == "trusted") {
            Integrity::Trusted
        } else {
            Integrity::Untrusted
        };
    let levels: Vec<(String,)> = authorizer
        .query(format!("confidentiality($c) <- confidentiality($c) {scope}").as_str())
        .map_err(crypto)?;
    let confidentiality = if levels.is_empty() {
        Confidentiality::Secret
    } else {
        levels
            .iter()
            .map(|(level,)| match level.as_str() {
                "public" => Confidentiality::Public,
                "internal" => Confidentiality::Internal,
                _ => Confidentiality::Secret,
            })
            .max()
            .unwrap_or(Confidentiality::Secret)
    };
    let origins: Vec<(String,)> = authorizer
        .query(format!("origin($o) <- origin($o) {scope}").as_str())
        .map_err(crypto)?;
    let endorsed: Vec<(String, String, String, i64, i64, String)> = authorizer
        .query(
            format!(
                "endorsement($id, $sink, $v, $w, $l, $n) <- endorsement($id, $sink, $v, $w, $l, $n) {scope}"
            )
            .as_str(),
        )
        .map_err(crypto)?;
    let fields: Vec<(String, String)> = authorizer
        .query(format!("endorsed_field($id, $f) <- endorsed_field($id, $f) {scope}").as_str())
        .map_err(crypto)?;
    let mut endorsements = Vec::with_capacity(endorsed.len());
    for (id, sink, validator, wall_ms, logical, node) in endorsed {
        let mut covered = fields
            .iter()
            .filter(|(owner, _)| *owner == id)
            .map(|(_, field)| field.clone())
            .collect::<Vec<_>>();
        covered.sort();
        endorsements.push(Endorsement {
            id,
            sink,
            validator,
            fields: covered,
            expires: Hlc {
                wall_ms: u64::try_from(wall_ms).map_err(crypto)?,
                logical: u32::try_from(logical).map_err(crypto)?,
                node,
            },
        });
    }
    endorsements.sort_by(|a, b| a.id.cmp(&b.id));
    if integrity == Integrity::Trusted {
        endorsements.clear();
    }

    Ok(TokenFacts {
        issuer: root.to_bytes_hex(),
        subject: NodeId(subject.clone()),
        hlc,
        label: Label {
            integrity,
            confidentiality,
            origins: origins
                .into_iter()
                .map(|(origin,)| NodeId(origin))
                .collect(),
            endorsements,
        },
        revocation_ids: biscuit
            .revocation_identifiers()
            .iter()
            .map(hex::encode)
            .collect(),
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::collections::BTreeSet;

    use super::*;

    fn key(seed: u8) -> KeyPair {
        keypair_from_seed(&[seed; 32]).unwrap()
    }

    fn hlc(wall_ms: u64) -> Hlc {
        Hlc {
            wall_ms,
            logical: 3,
            node: "kernel-a".into(),
        }
    }

    fn label(integrity: Integrity, origins: &[&str]) -> Label {
        Label {
            integrity,
            confidentiality: Confidentiality::Internal,
            origins: origins
                .iter()
                .map(|o| NodeId((*o).into()))
                .collect::<BTreeSet<_>>(),
            endorsements: vec![Endorsement {
                id: "e1".into(),
                sink: "tool://npm/publish".into(),
                validator: "semver".into(),
                fields: vec!["version".into()],
                expires: hlc(99),
            }],
        }
    }

    #[test]
    fn a_minted_token_round_trips_its_label() {
        let a = key(1);
        let original = label(Integrity::Untrusted, &["feed://x"]);
        let token = mint(&a, &NodeId("agent://a".into()), &original, &hlc(10)).unwrap();
        let facts = verify(&token, &[a.public()], &[]).unwrap();
        assert_eq!(facts.label, original);
        assert_eq!(facts.subject, NodeId("agent://a".into()));
        assert_eq!(facts.hlc, hlc(10));
        assert_eq!(facts.issuer, a.public().to_bytes_hex());
        assert_eq!(facts.revocation_ids.len(), 1);
    }

    #[test]
    fn an_untrusted_root_or_a_tampered_token_is_rejected() {
        let a = key(1);
        let token = mint(
            &a,
            &NodeId("agent://a".into()),
            &label(Integrity::Trusted, &[]),
            &hlc(1),
        )
        .unwrap();
        assert!(verify(&token, &[key(2).public()], &[]).is_err());
        let mut bytes = token.into_bytes();
        let middle = bytes.len() / 2;
        bytes[middle] = if bytes[middle] == b'A' { b'B' } else { b'A' };
        assert!(verify(&String::from_utf8(bytes).unwrap(), &[a.public()], &[]).is_err());
    }

    #[test]
    fn large_labels_verify_and_oversized_ones_are_refused_at_mint() {
        let a = key(1);
        let origins = (0..600)
            .map(|i| format!("feed://source/{i}"))
            .collect::<Vec<_>>();
        let mut large = label(Integrity::Untrusted, &[]);
        large.origins = origins.iter().map(|o| NodeId(o.clone())).collect();
        let token = mint(&a, &NodeId("agent://a".into()), &large, &hlc(1)).unwrap();
        // Repeated verification must not trip the Datalog time budget.
        for _ in 0..50 {
            assert_eq!(verify(&token, &[a.public()], &[]).unwrap().label, large);
        }

        large.origins = (0..1_000)
            .map(|i| NodeId(format!("feed://source/{i}")))
            .collect();
        assert!(matches!(
            mint(&a, &NodeId("agent://a".into()), &large, &hlc(1)),
            Err(KernelError::InvalidRequest(message)) if message.contains("token facts")
        ));
    }

    #[test]
    fn hops_accumulate_only_from_trusted_kernels() {
        let (a, b, mallory) = (key(1), key(2), key(3));
        let token = mint(
            &a,
            &NodeId("agent://a".into()),
            &label(Integrity::Trusted, &["repo://r"]),
            &hlc(1),
        )
        .unwrap();
        let forwarded = append_hop(
            &token,
            &[a.public()],
            &b,
            &label(Integrity::Untrusted, &["feed://x"]),
            &hlc(2),
        )
        .unwrap();

        let trusting_b = verify(&forwarded, &[a.public()], &[b.public()]).unwrap();
        assert_eq!(trusting_b.label.integrity, Integrity::Untrusted);
        assert_eq!(trusting_b.label.origins.len(), 2);
        assert_eq!(trusting_b.revocation_ids.len(), 2);

        // A hop signed by a kernel we do not trust contributes nothing.
        let forged = append_hop(
            &token,
            &[a.public()],
            &mallory,
            &label(Integrity::Untrusted, &["feed://y"]),
            &hlc(2),
        )
        .unwrap();
        let ignoring = verify(&forged, &[a.public()], &[b.public()]).unwrap();
        assert_eq!(ignoring.label.origins.len(), 1);
    }

    #[test]
    fn datalog_appended_by_a_holder_never_runs() {
        let a = key(1);
        let token = mint(
            &a,
            &NodeId("agent://a".into()),
            &label(Integrity::Trusted, &["repo://r"]),
            &hlc(1),
        )
        .unwrap();
        let parsed = Biscuit::from_base64(&token, a.public()).unwrap();
        let appended = |code: &str| {
            parsed
                .append(BlockBuilder::new().code(code).unwrap())
                .unwrap()
                .to_base64()
                .unwrap()
        };
        // Facts a holder appends are ignored, as before.
        let facts = appended(r#"origin("feed://forged"); integrity("trusted");"#);
        let read = verify(&facts, &[a.public()], &[]).unwrap();
        assert_eq!(read.label.origins.len(), 1);
        // Rules and checks make the token invalid before the authorizer runs them.
        for code in [
            r#"expensive($x, $y) <- origin($x), origin($y)"#,
            r#"check if subject("agent://a")"#,
            r#"reject if subject("agent://b")"#,
        ] {
            let error = verify(&appended(code), &[a.public()], &[]).unwrap_err();
            assert!(error.to_string().contains("facts only"), "{code}: {error}");
        }
        // So do too many blocks.
        let mut long = parsed;
        for _ in 0..MAX_BLOCKS {
            long = long
                .append(BlockBuilder::new().code(r#"note("x")"#).unwrap())
                .unwrap();
        }
        let error = verify(&long.to_base64().unwrap(), &[a.public()], &[]).unwrap_err();
        assert!(error.to_string().contains("blocks"), "{error}");
    }

    #[test]
    fn a_rule_disguised_in_its_printed_form_is_still_refused() {
        use biscuit_auth::builder::{Predicate, Rule, var};
        let a = key(1);
        let token = mint(
            &a,
            &NodeId("agent://a".into()),
            &label(Integrity::Trusted, &["repo://r"]),
            &hlc(1),
        )
        .unwrap();
        let parsed = Biscuit::from_base64(&token, a.public()).unwrap();
        // Biscuit prints names and strings without escaping them. A rule whose head predicate is
        // named `ok(1); //` prints as the fact `ok(1);` followed by a line comment.
        let disguised = Rule::new(
            Predicate::new("ok(1); //".to_owned(), vec![int(1)]),
            vec![
                Predicate::new("origin".to_owned(), vec![var("a")]),
                Predicate::new("origin".to_owned(), vec![var("b")]),
            ],
            vec![],
            vec![],
        );
        let appended = parsed
            .append(BlockBuilder::new().rule(disguised).unwrap())
            .unwrap()
            .to_base64()
            .unwrap();
        let error = verify(&appended, &[a.public()], &[]).unwrap_err();
        assert!(error.to_string().contains("facts only"), "{error}");
        // A string that closes its own quotes is still one ignored string in a holder's block.
        let quoted = parsed
            .append(
                BlockBuilder::new()
                    .fact(fact("note", &[string(r#"a"); check if false; note("b"#)]))
                    .unwrap(),
            )
            .unwrap()
            .to_base64()
            .unwrap();
        assert_eq!(
            verify(&quoted, &[a.public()], &[])
                .unwrap()
                .label
                .origins
                .len(),
            1
        );
    }
}
