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
//!
//! The kernel reads a token's facts itself, from their encoding, and evaluates no Datalog. Whether
//! data is trusted therefore depends on the token alone, never on a time budget.

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::iter;

use biscuit_auth::{
    Algorithm, Biscuit, BlockBuilder, KeyPair, PrivateKey,
    builder::{Fact, fact, int, string},
    error,
};
use sanitaire_schema::{Confidentiality, Endorsement, Hlc, Integrity, Label, NodeId, TokenFacts};
use sha2::{Digest, Sha256};

use crate::KernelError;
use crate::blocks::{self, Block, Encoded, Envelope, Term, writable};

/// A token public key (re-exported so callers need not depend on `biscuit-auth`).
pub use biscuit_auth::PublicKey;

/// Longest token a kernel mints or reads, in characters.
pub const MAX_LENGTH: usize = blocks::MAX_LENGTH;

/// Most facts one block may carry. A label that would not fit is rejected when the token is
/// minted, not when someone tries to verify it.
pub const MAX_BLOCK_FACTS: usize = blocks::MAX_FACTS;

/// Most blocks a token may have: its authority block and one per forwarding hop.
pub const MAX_BLOCKS: usize = blocks::MAX_BLOCKS;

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
    let mut named = BTreeMap::new();
    for endorsement in &label.endorsements {
        if *named.entry(&endorsement.id).or_insert(endorsement) != endorsement {
            return Err(KernelError::InvalidRequest(format!(
                "label has two different endorsements with the identifier {}",
                endorsement.id
            )));
        }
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
/// Fails if the label gives two different endorsements one identifier, or the token cannot be built
/// or would be longer or fuller than a kernel reads.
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
    let token = builder
        .build(key)
        .map_err(crypto)?
        .to_base64()
        .map_err(crypto)?;
    writable(token, MAX_BLOCKS)
}

/// A token whose signatures verify.
pub(crate) struct Opened {
    pub biscuit: Biscuit,
    /// The root key that verified it.
    pub root: PublicKey,
    /// Its blocks, the authority block first.
    pub blocks: Vec<Block>,
}

/// Checks what a token's blocks hold against the limits of [`crate::blocks`], and only then
/// verifies its signatures against the trusted root keys.
pub(crate) fn open(envelope: Envelope, roots: &[PublicKey]) -> Result<Opened, KernelError> {
    let encoded = Encoded::decode(envelope)?;
    let chosen = Cell::new(None);
    let biscuit = Biscuit::from(encoded.bytes(), |hint: Option<u32>| {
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
    let blocks = encoded.read(&biscuit)?;
    Ok(Opened {
        biscuit,
        root,
        blocks,
    })
}

/// Appends a third-party block for a forwarding hop: this kernel's label facts and causal time,
/// signed with its token key.
///
/// # Errors
/// Fails if the token does not verify against `roots`, the label gives two different endorsements
/// one identifier, or the token cannot be built or would be longer or fuller than a kernel reads.
pub fn append_hop(
    token: &str,
    roots: &[PublicKey],
    key: &KeyPair,
    label: &Label,
    hlc: &Hlc,
) -> Result<String, KernelError> {
    let Opened { biscuit, .. } = open(Envelope::decode(token, MAX_BLOCKS)?, roots)?;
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
    let token = biscuit
        .append_third_party(key.public(), response)
        .map_err(crypto)?
        .to_base64()
        .map_err(crypto)?;
    writable(token, MAX_BLOCKS)
}

/// The terms of every fact in `blocks` named `name` that has `N` terms. As in Datalog, a fact with
/// another number of terms is a different predicate.
fn rows<'a, const N: usize>(
    blocks: &[&'a Block],
    name: &str,
) -> impl Iterator<Item = &'a [Term; N]> {
    blocks
        .iter()
        .flat_map(|block| &block.facts)
        .filter(move |fact| fact.name == name)
        .filter_map(|fact| fact.terms.as_slice().try_into().ok())
}

fn malformed(name: &str) -> KernelError {
    KernelError::Crypto(format!("the token has a malformed {name}"))
}

/// The distinct strings that the facts `name(string)` of `blocks` carry.
fn strings<'a>(blocks: &[&'a Block], name: &str) -> Result<BTreeSet<&'a str>, KernelError> {
    rows(blocks, name)
        .map(|row| match row {
            [Term::Str(text)] => Ok(text.as_str()),
            _ => Err(malformed(name)),
        })
        .collect()
}

fn stamp(wall_ms: i64, logical: i64, node: &str) -> Result<Hlc, KernelError> {
    Ok(Hlc {
        wall_ms: u64::try_from(wall_ms).map_err(crypto)?,
        logical: u32::try_from(logical).map_err(crypto)?,
        node: node.to_owned(),
    })
}

/// The distinct endorsements that `blocks` carry, sorted by identifier. Each covers the fields that
/// its own block lists under its identifier: a label then says no more than its facts, and no
/// kernel adds to what another endorsed.
fn endorsements(blocks: &[&Block]) -> Result<Vec<Endorsement>, KernelError> {
    let mut found = BTreeSet::new();
    for block in blocks {
        let mut fields: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
        for row in rows(&[*block], "endorsed_field") {
            let [Term::Str(id), Term::Str(field)] = row else {
                return Err(malformed("endorsed_field"));
            };
            fields.entry(id).or_default().insert(field);
        }
        let mut named = BTreeMap::new();
        for row in rows(&[*block], "endorsement") {
            let [
                Term::Str(id),
                Term::Str(sink),
                Term::Str(validator),
                Term::Int(wall_ms),
                Term::Int(logical),
                Term::Str(node),
            ] = row
            else {
                return Err(malformed("endorsement"));
            };
            let terms = (sink, validator, *wall_ms, *logical, node);
            if *named.entry(id.as_str()).or_insert(terms) != terms {
                return Err(KernelError::Crypto(
                    "a block of the token gives two endorsements one identifier".to_owned(),
                ));
            }
        }
        found.extend(
            named
                .into_iter()
                .map(|(id, terms)| (id, terms, fields.remove(id).unwrap_or_default())),
        );
    }
    found
        .into_iter()
        .map(|(id, (sink, validator, wall_ms, logical, node), fields)| {
            Ok(Endorsement {
                id: id.to_owned(),
                sink: sink.clone(),
                validator: validator.clone(),
                fields: fields.into_iter().map(str::to_owned).collect(),
                expires: stamp(wall_ms, logical, node)?,
            })
        })
        .collect()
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
    let Opened {
        biscuit,
        root,
        blocks,
    } = open(Envelope::decode(token, MAX_BLOCKS)?, roots)?;
    let (authority, later) = blocks
        .split_first()
        .ok_or_else(|| KernelError::Crypto("the token has no blocks".to_owned()))?;
    if authority.facts.iter().any(|fact| fact.name == "delegation") {
        return Err(KernelError::Crypto(
            "the token is a delegation token, not a provenance token".to_owned(),
        ));
    }
    // Only the minting kernel names the subject and the time. A forwarding kernel adds to the
    // label. What anyone else appended is not read.
    let counted = iter::once(authority)
        .chain(later.iter().filter(|block| {
            block
                .external_key
                .is_some_and(|signer| trusted.contains(&signer))
        }))
        .collect::<Vec<_>>();

    let subjects = strings(&[authority], "subject")?;
    let (Some(subject), 1) = (subjects.first(), subjects.len()) else {
        return Err(KernelError::Crypto(
            "token must name exactly one subject".to_owned(),
        ));
    };
    let stamps = rows(&[authority], "hlc")
        .map(|row| match row {
            [Term::Int(wall_ms), Term::Int(logical), Term::Str(node)] => {
                stamp(*wall_ms, *logical, node)
            }
            _ => Err(malformed("hlc")),
        })
        .collect::<Result<BTreeSet<_>, _>>()?;
    let (Some(hlc), 1) = (stamps.first(), stamps.len()) else {
        return Err(KernelError::Crypto(
            "token must carry exactly one timestamp".to_owned(),
        ));
    };

    let integrities = strings(&counted, "integrity")?;
    let integrity =
        if !integrities.is_empty() && integrities.iter().all(|value| *value == "trusted") {
            Integrity::Trusted
        } else {
            Integrity::Untrusted
        };
    let confidentiality = strings(&counted, "confidentiality")?
        .into_iter()
        .map(|level| match level {
            "public" => Confidentiality::Public,
            "internal" => Confidentiality::Internal,
            _ => Confidentiality::Secret,
        })
        .max()
        .unwrap_or(Confidentiality::Secret);
    let origins = strings(&counted, "origin")?;
    let mut endorsements = endorsements(&counted)?;
    if integrity == Integrity::Trusted {
        endorsements.clear();
    }

    Ok(TokenFacts {
        issuer: root.to_bytes_hex(),
        subject: NodeId((*subject).to_owned()),
        hlc: hlc.clone(),
        label: Label {
            integrity,
            confidentiality,
            origins: origins
                .into_iter()
                .map(|origin| NodeId(origin.to_owned()))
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

    use std::time::Duration;

    use biscuit_auth::{AuthorizerBuilder, AuthorizerLimits};
    use proptest::prelude::*;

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
        assert_eq!(verify(&token, &[a.public()], &[]).unwrap().label, large);

        large.origins = (0..1_000)
            .map(|i| NodeId(format!("feed://source/{i}")))
            .collect();
        assert!(matches!(
            mint(&a, &NodeId("agent://a".into()), &large, &hlc(1)),
            Err(KernelError::InvalidRequest(message)) if message.contains("token facts")
        ));
    }

    #[test]
    fn the_fullest_label_a_kernel_writes_is_read_back() {
        let a = key(1);
        // As many endorsements as fit, no two sharing a string.
        let mut full = label(Integrity::Untrusted, &[]);
        full.endorsements = (0..MAX_BLOCK_FACTS - 5)
            .map(|i| Endorsement {
                id: format!("endorsement-{i:03}"),
                sink: format!("tool://npm/publish/{i:03}"),
                validator: format!("semver-{i:03}"),
                fields: vec![],
                expires: Hlc {
                    node: format!("spiffe://example.org/kernel/{i:03}"),
                    ..hlc(99)
                },
            })
            .collect();
        let subject = NodeId("agent://a".into());
        let token = mint(&a, &subject, &full, &hlc(1)).unwrap();
        assert_eq!(verify(&token, &[a.public()], &[]).unwrap().label, full);
        // A forwarding kernel can add as much again: its block has a table of its own.
        let forwarded = append_hop(&token, &[a.public()], &a, &full, &hlc(2)).unwrap();
        assert_eq!(
            verify(&forwarded, &[a.public()], &[a.public()])
                .unwrap()
                .label,
            full
        );
    }

    #[test]
    fn a_kernel_issues_no_token_that_it_would_not_read() {
        let a = key(1);
        let subject = NodeId("agent://a".into());
        let long = "x".repeat(MAX_LENGTH);
        let error = mint(
            &a,
            &subject,
            &label(Integrity::Untrusted, &[&long]),
            &hlc(1),
        )
        .unwrap_err();
        assert!(
            matches!(&error, KernelError::InvalidRequest(message) if message.contains("characters long")),
            "{error}"
        );

        let plain = label(Integrity::Trusted, &[]);
        let mut token = mint(&a, &subject, &plain, &hlc(1)).unwrap();
        let error = append_hop(
            &token,
            &[a.public()],
            &a,
            &label(Integrity::Untrusted, &[&long]),
            &hlc(2),
        )
        .unwrap_err();
        assert!(
            matches!(&error, KernelError::InvalidRequest(message) if message.contains("characters long")),
            "{error}"
        );
        for hop in 1..MAX_BLOCKS {
            token = append_hop(&token, &[a.public()], &a, &plain, &hlc(1 + hop as u64)).unwrap();
        }
        assert_eq!(
            verify(&token, &[a.public()], &[a.public()])
                .unwrap()
                .revocation_ids
                .len(),
            MAX_BLOCKS
        );
        let error = append_hop(&token, &[a.public()], &a, &plain, &hlc(99)).unwrap_err();
        assert!(
            matches!(&error, KernelError::InvalidRequest(message) if message.contains("65 blocks")),
            "{error}"
        );
    }

    #[test]
    fn the_limits_come_before_the_signatures() {
        let a = key(1);
        let token = mint(
            &a,
            &NodeId("agent://a".into()),
            &label(Integrity::Trusted, &[]),
            &hlc(1),
        )
        .unwrap();
        let mut long = Biscuit::from_base64(&token, a.public()).unwrap();
        for _ in 0..MAX_BLOCKS {
            long = long.append(BlockBuilder::new()).unwrap();
        }
        let other = Biscuit::from_base64(&token, a.public())
            .unwrap()
            .append_with_keypair(
                &KeyPair::new_with_algorithm(Algorithm::Secp256r1),
                BlockBuilder::new(),
            )
            .unwrap();
        // No token is signed with a trusted key. Only the first gets as far as that.
        let stranger = [key(2).public()];
        let error = verify(&token, &stranger, &[]).unwrap_err().to_string();
        assert!(!error.contains("block"), "{error}");
        for (token, limit) in [(long, "65 blocks"), (other, "not an Ed25519 key")] {
            let error = verify(&token.to_base64().unwrap(), &stranger, &[])
                .unwrap_err()
                .to_string();
            assert!(error.contains(limit), "{error}");
        }
    }

    /// The specification of [`verify`]: the same questions put to Biscuit's Datalog engine. It
    /// answers per block, so what two blocks both say comes back twice; a label says it once.
    ///
    /// Endorsements are asked for block by block. A query can name a block only by its signer, so
    /// no trusted key may have signed two.
    fn by_datalog(
        token: &str,
        roots: &[PublicKey],
        trusted: &[PublicKey],
    ) -> Result<TokenFacts, error::Token> {
        let biscuit = Biscuit::from_base64(token, roots[0])?;
        let mut authorizer = AuthorizerBuilder::new()
            .set_limits(AuthorizerLimits {
                max_time: Duration::from_secs(60),
                ..AuthorizerLimits::default()
            })
            .build(&biscuit)?;
        let sources = iter::once("authority".to_owned())
            .chain(
                trusted
                    .iter()
                    .map(|key| format!("ed25519/{}", key.to_bytes_hex())),
            )
            .collect::<Vec<_>>();
        let scope = format!("trusting {}", sources.join(", "));
        let odd = |what: &str| error::Token::ConversionError(what.to_owned());

        let subjects: Vec<(String,)> =
            authorizer.query("subject($s) <- subject($s) trusting authority")?;
        let [(subject,)] = subjects.as_slice() else {
            return Err(odd("subjects"));
        };
        let time = |(wall_ms, logical, node): (i64, i64, String)| {
            Ok::<_, error::Token>(Hlc {
                wall_ms: u64::try_from(wall_ms).map_err(|_| odd("time"))?,
                logical: u32::try_from(logical).map_err(|_| odd("time"))?,
                node,
            })
        };
        let mut stamps: Vec<(i64, i64, String)> =
            authorizer.query("hlc($w, $l, $n) <- hlc($w, $l, $n) trusting authority")?;
        let (Some(stamp), true) = (stamps.pop(), stamps.is_empty()) else {
            return Err(odd("timestamps"));
        };
        let hlc = time(stamp)?;

        let integrities: Vec<(String,)> =
            authorizer.query(format!("integrity($i) <- integrity($i) {scope}").as_str())?;
        let integrity =
            if !integrities.is_empty() && integrities.iter().all(|(value,)| value == "trusted") {
                Integrity::Trusted
            } else {
                Integrity::Untrusted
            };
        let levels: Vec<(String,)> = authorizer
            .query(format!("confidentiality($c) <- confidentiality($c) {scope}").as_str())?;
        let confidentiality = levels
            .iter()
            .map(|(level,)| match level.as_str() {
                "public" => Confidentiality::Public,
                "internal" => Confidentiality::Internal,
                _ => Confidentiality::Secret,
            })
            .max()
            .unwrap_or(Confidentiality::Secret);
        let origins: Vec<(String,)> =
            authorizer.query(format!("origin($o) <- origin($o) {scope}").as_str())?;
        let mut found = BTreeSet::new();
        for source in sources {
            let endorsed: Vec<(String, String, String, i64, i64, String)> = authorizer.query(
                format!(
                    "endorsement($id, $sink, $v, $w, $l, $n) <- endorsement($id, $sink, $v, $w, $l, $n) trusting {source}"
                )
                .as_str(),
            )?;
            let fields: Vec<(String, String)> = authorizer.query(
                format!("endorsed_field($id, $f) <- endorsed_field($id, $f) trusting {source}")
                    .as_str(),
            )?;
            let mut named = BTreeSet::new();
            for (id, sink, validator, wall_ms, logical, node) in endorsed {
                if !named.insert(id.clone()) {
                    return Err(odd("identifiers"));
                }
                let covered = fields
                    .iter()
                    .filter(|(owner, _)| *owner == id)
                    .map(|(_, field)| field.clone())
                    .collect::<BTreeSet<_>>();
                let expires = time((wall_ms, logical, node))?;
                found.insert((id, sink, validator, expires, covered));
            }
        }
        let mut endorsements = found
            .into_iter()
            .map(|(id, sink, validator, expires, covered)| Endorsement {
                id,
                sink,
                validator,
                fields: covered.into_iter().collect(),
                expires,
            })
            .collect::<Vec<_>>();
        if integrity == Integrity::Trusted {
            endorsements.clear();
        }
        Ok(TokenFacts {
            issuer: roots[0].to_bytes_hex(),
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

    /// One of a few strings, so that facts repeat and refer to each other.
    fn word() -> impl Strategy<Value = biscuit_auth::builder::Term> {
        prop::sample::select(vec![
            "trusted",
            "untrusted",
            "public",
            "internal",
            "x",
            "y",
            "",
        ])
        .prop_map(string)
    }

    /// A term where the kernel writes a string or an integer. Rarely, one it never writes.
    fn term(whole: bool) -> impl Strategy<Value = biscuit_auth::builder::Term> {
        use biscuit_auth::builder::{boolean, bytes, set};
        prop_oneof![
            30 => if whole { (0..3_i64).prop_map(int).boxed() } else { word().boxed() },
            1 => word(),
            1 => (-1..6_000_000_000_i64).prop_map(int),
            1 => any::<bool>().prop_map(boolean),
            1 => Just(bytes(b"x")),
            1 => Just(set([string("x")].into())),
        ]
    }

    /// A fact of a kernel's vocabulary, now and then with a term too many or too few.
    fn any_fact() -> impl Strategy<Value = Fact> {
        prop::sample::select(vec![
            ("subject", "s"),
            ("hlc", "iis"),
            ("integrity", "s"),
            ("confidentiality", "s"),
            ("origin", "s"),
            ("endorsement", "sssiis"),
            ("endorsed_field", "ss"),
            ("note", "s"),
        ])
        .prop_flat_map(|(name, shape)| {
            let terms = shape
                .chars()
                .map(|kind| term(kind == 'i'))
                .collect::<Vec<_>>();
            (
                Just(name),
                terms,
                prop::sample::select(vec![0, 0, 0, 0, 0, 0, 0, 0, 1, 2]),
            )
        })
        .prop_map(|(name, mut terms, change)| {
            match change {
                1 => terms.push(string("x")),
                2 => drop(terms.pop()),
                _ => {}
            }
            fact(name, &terms)
        })
    }

    #[derive(Debug, Clone, Copy)]
    enum Signer {
        Holder,
        Trusted,
        Stranger,
    }

    proptest! {
        #![proptest_config(ProptestConfig { cases: 128, ..ProptestConfig::default() })]

        /// Whatever facts the authority block and up to three later blocks carry, `verify` reads
        /// what Biscuit's Datalog engine answers, and refuses what it cannot answer.
        #[test]
        fn verify_reads_what_datalog_would_answer(
            named in prop::bool::weighted(0.9),
            root in prop::collection::vec(any_fact(), 0..8),
            later in prop::collection::vec(
                (
                    prop::sample::select(vec![Signer::Holder, Signer::Trusted, Signer::Stranger]),
                    prop::collection::vec(any_fact(), 0..6),
                ),
                0..4,
            ),
        ) {
            let (a, mallory) = (key(1), key(2));
            // A trusted kernel for each block after the first.
            let kernels = [key(10), key(11), key(12)];
            let mut authority = root;
            if named {
                // Without a second subject or time, most tokens are readable.
                authority.retain(|fact| !["subject", "hlc"].contains(&fact.predicate.name.as_str()));
                authority.push(fact("subject", &[string("agent://a")]));
                authority.push(hlc_terms("hlc", &hlc(7)).unwrap());
            }
            let mut builder = Biscuit::builder().root_key_id(root_key_id(&a.public()));
            for fact in authority {
                builder = builder.fact(fact).unwrap();
            }
            let mut token = builder.build(&a).unwrap();
            for (kernel, (signer, facts)) in kernels.iter().zip(later) {
                let mut block = BlockBuilder::new();
                for fact in facts {
                    block = block.fact(fact).unwrap();
                }
                let key = match signer {
                    Signer::Holder => {
                        token = token.append(block).unwrap();
                        continue;
                    }
                    Signer::Trusted => kernel,
                    Signer::Stranger => &mallory,
                };
                let response = token
                    .third_party_request()
                    .unwrap()
                    .create_block(&key.private(), block)
                    .unwrap();
                token = token.append_third_party(key.public(), response).unwrap();
            }
            let token = token.to_base64().unwrap();
            let (roots, trusted) = ([a.public()], kernels.map(|kernel| kernel.public()));
            match (verify(&token, &roots, &trusted), by_datalog(&token, &roots, &trusted)) {
                (Ok(ours), Ok(datalog)) => prop_assert_eq!(ours, datalog),
                (Err(_), Err(_)) => {}
                (ours, datalog) => prop_assert!(false, "{:?} but Datalog {:?}", ours, datalog),
            }
        }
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
        // Both kernels carry the same endorsement. It is one endorsement of one field.
        assert_eq!(
            trusting_b.label.endorsements,
            label(Integrity::Untrusted, &[]).endorsements
        );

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
    fn an_endorsement_covers_only_the_fields_of_its_own_block() {
        let (a, b) = (key(1), key(2));
        let minted = label(Integrity::Untrusted, &[]);
        let mut forwarded = minted.clone();
        forwarded.endorsements[0].fields = vec!["registry".into()];
        let token = mint(&a, &NodeId("agent://a".into()), &minted, &hlc(1)).unwrap();
        let token = append_hop(&token, &[a.public()], &b, &forwarded, &hlc(2)).unwrap();
        assert_eq!(
            verify(&token, &[a.public()], &[b.public()])
                .unwrap()
                .label
                .endorsements,
            [forwarded.endorsements, minted.endorsements].concat()
        );
    }

    #[test]
    fn an_identifier_names_one_endorsement_in_a_block() {
        let a = key(1);
        let subject = NodeId("agent://a".into());
        let mut label = label(Integrity::Untrusted, &[]);
        // Saying the same twice changes nothing.
        label.endorsements.push(label.endorsements[0].clone());
        let token = mint(&a, &subject, &label, &hlc(1)).unwrap();
        let read = verify(&token, &[a.public()], &[]).unwrap();
        assert_eq!(read.label.endorsements, label.endorsements[1..]);

        label.endorsements[1].fields.push("registry".into());
        let error = mint(&a, &subject, &label, &hlc(1)).unwrap_err();
        assert!(
            matches!(&error, KernelError::InvalidRequest(message) if message.contains("identifier e1")),
            "{error}"
        );

        // Nor does a kernel read a block that does it, whoever built it.
        let mut builder = Biscuit::builder()
            .root_key_id(root_key_id(&a.public()))
            .fact(fact("subject", &[string("agent://a")]))
            .unwrap()
            .fact(hlc_terms("hlc", &hlc(1)).unwrap())
            .unwrap();
        for sink in ["tool://npm/publish", "tool://shell"] {
            let terms = [
                string("e1"),
                string(sink),
                string("semver"),
                int(99),
                int(0),
                string("kernel-a"),
            ];
            builder = builder.fact(fact("endorsement", &terms)).unwrap();
        }
        let token = builder.build(&a).unwrap().to_base64().unwrap();
        let error = verify(&token, &[a.public()], &[]).unwrap_err().to_string();
        assert!(error.contains("one identifier"), "{error}");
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
        // Rules and checks make the token invalid.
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
