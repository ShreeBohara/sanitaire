//! Reads a token's blocks from their protobuf encoding, never from printed Datalog, and holds them
//! to fixed limits.
//!
//! Biscuit prints names and strings without escaping them, so a block read back through its
//! printed source is not always the block that was signed. A rule whose head predicate is named
//! `ok(1); //` prints as the fact `ok(1);` followed by a comment, and a string that closes its own
//! quotes prints as several terms. Every check the kernel makes on a token's blocks reads the
//! decoded protobuf instead: the same bytes, decoded by the same schema, that Biscuit verified.
//!
//! Anyone holding a token can append blocks to it, so a token's root signature does not say how
//! much the token carries. [`Envelope`] checks its length, its number of blocks and the kind of its
//! keys, and [`Encoded`] what each block holds, before Biscuit verifies a signature. Kernels hold
//! the tokens they write to the same limits ([`writable`]), so none issues a token that another
//! would not read.

use std::iter;

use biscuit_auth::{
    Biscuit, PublicKey,
    datalog::{self, SymbolTable},
    error,
    format::{
        convert,
        schema::{self, map_key, public_key::Algorithm, term::Content},
    },
};
use prost::Message;

use crate::KernelError;

/// Longest token the kernel reads, in characters.
pub(crate) const MAX_LENGTH: usize = 512 * 1024;

/// Most blocks a token may have: its authority block and one per hop.
pub(crate) const MAX_BLOCKS: usize = 64;

/// Most facts one block may carry.
pub(crate) const MAX_FACTS: usize = 900;

/// Most strings one symbol table may list. The authority block and the blocks a holder appended
/// share one table; a third-party block has its own. The fullest block a kernel writes, of
/// endorsements with four strings each, lists about 3,600.
pub(crate) const MAX_STRINGS: usize = 4_096;

/// Most text the facts of a token may name, in bytes. A table lists a string once however many
/// facts name it. Here a string counts each time, inside a list or a map too, because reading a
/// fact copies what it names.
pub(crate) const MAX_TEXT: u64 = 4 * 1024 * 1024;

/// A term of a fact. The kernel writes only strings and integers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Term {
    Str(String),
    Int(i64),
    /// Any other kind of term (dates, bytes, booleans, sets, arrays, maps, null).
    Other,
}

/// A fact: a predicate name and its terms.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Fact {
    pub name: String,
    pub terms: Vec<Term>,
}

/// One block of a token.
#[derive(Debug, Clone)]
pub(crate) struct Block {
    /// The key that signed a third-party block; `None` for the authority block and for blocks the
    /// holder appended.
    pub external_key: Option<PublicKey>,
    pub facts: Vec<Fact>,
}

fn format(error: impl std::fmt::Display) -> KernelError {
    KernelError::Crypto(error.to_string())
}

fn refused(message: impl Into<String>) -> KernelError {
    KernelError::Crypto(message.into())
}

/// A token's outer message: its blocks, not decoded yet, and their signatures, not verified yet.
#[derive(Debug)]
pub(crate) struct Envelope {
    bytes: Vec<u8>,
    message: schema::Biscuit,
}

impl Envelope {
    /// Decodes the outer message of a token of at most `max_blocks` blocks.
    ///
    /// # Errors
    /// Fails if the token is too long, does not decode, has too many blocks, or names a key that is
    /// not an Ed25519 key.
    pub(crate) fn decode(token: &str, max_blocks: usize) -> Result<Self, KernelError> {
        if token.len() > MAX_LENGTH {
            return Err(refused(format!(
                "token is {} characters long; at most {MAX_LENGTH} are read",
                token.len()
            )));
        }
        // Biscuit's own decoder and settings, so a string is a token here exactly if it is one to
        // Biscuit, and an error reads the same.
        let bytes = base64::decode_config(token, base64::URL_SAFE)
            .map_err(|error| format(error::Token::from(error)))?;
        let message = schema::Biscuit::decode(bytes.as_slice()).map_err(format)?;
        let count = 1 + message.blocks.len();
        if count > max_blocks {
            return Err(refused(format!(
                "token has {count} blocks; at most {max_blocks} are read"
            )));
        }
        // Kernels sign with nothing else. With one kind of key, the number of blocks also bounds
        // the work that the signatures take.
        for (index, block) in iter::once(&message.authority)
            .chain(&message.blocks)
            .enumerate()
        {
            let signer = block.external_signature.as_ref();
            if iter::once(&block.next_key)
                .chain(signer.map(|signature| &signature.public_key))
                .any(|key| key.algorithm != Algorithm::Ed25519 as i32)
            {
                return Err(refused(format!(
                    "block {index} of the token names a key that is not an Ed25519 key"
                )));
            }
        }
        Ok(Self { bytes, message })
    }

    /// The key that each block after the authority block claims as its third-party signer, with the
    /// block's index. A block without one is a holder's.
    pub(crate) fn signers(&self) -> impl Iterator<Item = (usize, Option<&schema::PublicKey>)> {
        (1..).zip(self.message.blocks.iter().map(|block| {
            block
                .external_signature
                .as_ref()
                .map(|signature| &signature.public_key)
        }))
    }
}

/// A decoded token that keeps to the limits. Nothing in it is verified yet.
#[derive(Debug)]
pub(crate) struct Encoded {
    bytes: Vec<u8>,
    blocks: Vec<schema::Block>,
    /// The strings that facts of the authority block and of the holder's blocks name by number.
    shared: SymbolTable,
}

impl Encoded {
    /// Decodes a token's blocks and checks them against the limits. The work this takes grows only
    /// with the token's length.
    ///
    /// # Errors
    /// Fails if a block does not decode, is over a limit, or carries anything but facts: rules,
    /// checks, scopes or the public keys that scopes name.
    pub(crate) fn decode(envelope: Envelope) -> Result<Self, KernelError> {
        let Envelope { bytes, message } = envelope;
        let signed = || iter::once(&message.authority).chain(&message.blocks);
        let mut blocks = Vec::with_capacity(1 + message.blocks.len());
        let mut shared = Vec::new();
        for (index, signed) in signed().enumerate() {
            let block = schema::Block::decode(signed.block.as_slice()).map_err(format)?;
            if !block.rules.is_empty()
                || !block.checks.is_empty()
                || !block.scope.is_empty()
                || !block.public_keys.is_empty()
            {
                return Err(refused(format!(
                    "block {index} of the token carries rules, checks, scopes or public keys; kernel tokens carry facts only"
                )));
            }
            if block.facts.len() > MAX_FACTS {
                return Err(refused(format!(
                    "block {index} of the token carries {} facts; at most {MAX_FACTS} are read",
                    block.facts.len()
                )));
            }
            let listed = if signed.external_signature.is_some() {
                block.symbols.len()
            } else {
                shared.extend_from_slice(&block.symbols);
                shared.len()
            };
            if listed > MAX_STRINGS {
                return Err(refused(format!(
                    "block {index} of the token brings its table to {listed} strings; at most {MAX_STRINGS} are read"
                )));
            }
            blocks.push(block);
        }
        let shared = SymbolTable::from(shared).map_err(format)?;

        let mut text = 0_u64;
        for (signed, block) in signed().zip(&blocks) {
            let own;
            let strings = if signed.external_signature.is_some() {
                own = SymbolTable::from(block.symbols.clone()).map_err(format)?;
                &own
            } else {
                &shared
            };
            text += block
                .facts
                .iter()
                .map(|fact| named_text(fact, strings))
                .sum::<u64>();
        }
        if text > MAX_TEXT {
            return Err(refused(format!(
                "the token's facts name {text} bytes of text; at most {MAX_TEXT} are read"
            )));
        }
        Ok(Self {
            bytes,
            blocks,
            shared,
        })
    }

    /// The token's bytes, for Biscuit to verify.
    pub(crate) fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Reads the blocks. `biscuit` is this token, verified: what Biscuit made of
    /// [`bytes`](Self::bytes).
    ///
    /// # Errors
    /// Fails if Biscuit would not evaluate a block: its version is unknown or too old for what it
    /// carries, or a fact names a string that no table lists.
    pub(crate) fn read(&self, biscuit: &Biscuit) -> Result<Vec<Block>, KernelError> {
        self.blocks
            .iter()
            .enumerate()
            .map(|(index, block)| {
                let external_key = biscuit.block_external_key(index).map_err(format)?;
                let block =
                    convert::proto_block_to_token_block(block, external_key).map_err(format)?;
                let strings = if external_key.is_some() {
                    &block.symbols
                } else {
                    &self.shared
                };
                let facts = block
                    .facts
                    .iter()
                    .map(|fact| read_fact(fact, strings))
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(Block {
                    external_key,
                    facts,
                })
            })
            .collect()
    }
}

/// Bytes of text that `fact` names: its predicate, and each string in its terms.
fn named_text(fact: &schema::Fact, strings: &SymbolTable) -> u64 {
    let length = |index| {
        strings
            .get_symbol(index)
            .map_or(0, |text| text.len() as u64)
    };
    length(fact.predicate.name)
        + fact
            .predicate
            .terms
            .iter()
            .map(|term| text_in(term, &length))
            .sum::<u64>()
}

/// Bytes of text in `term`: a string, or the strings anywhere in a set, a list or a map. The
/// protobuf decoder bounds how deep those nest.
fn text_in(term: &schema::Term, length: &impl Fn(u64) -> u64) -> u64 {
    match &term.content {
        Some(Content::String(index)) => length(*index),
        Some(Content::Set(set)) => set.set.iter().map(|term| text_in(term, length)).sum(),
        Some(Content::Array(list)) => list.array.iter().map(|term| text_in(term, length)).sum(),
        Some(Content::Map(map)) => map
            .entries
            .iter()
            .map(|entry| {
                let key = match &entry.key.content {
                    Some(map_key::Content::String(index)) => length(*index),
                    _ => 0,
                };
                key + text_in(&entry.value, length)
            })
            .sum(),
        _ => 0,
    }
}

fn read_fact(fact: &datalog::Fact, strings: &SymbolTable) -> Result<Fact, KernelError> {
    let name = strings.print_symbol(fact.predicate.name).map_err(format)?;
    let terms = fact
        .predicate
        .terms
        .iter()
        .map(|term| match term {
            datalog::Term::Str(index) => strings.print_symbol(*index).map(Term::Str),
            datalog::Term::Integer(value) => Ok(Term::Int(*value)),
            _ => Ok(Term::Other),
        })
        .collect::<Result<Vec<_>, _>>()
        .map_err(format)?;
    Ok(Fact { name, terms })
}

/// Passes on a token this kernel built, if a kernel would read it back.
///
/// # Errors
/// Fails, naming the limit, if the token breaks one.
pub(crate) fn writable(token: String, max_blocks: usize) -> Result<String, KernelError> {
    Envelope::decode(&token, max_blocks)
        .and_then(Encoded::decode)
        .map_err(unreadable)?;
    Ok(token)
}

/// What to tell whoever asked for a token that kernels would refuse with `error`.
pub(crate) fn unreadable(error: KernelError) -> KernelError {
    match error {
        KernelError::Crypto(limit) => {
            KernelError::InvalidRequest(format!("no kernel would read this token back: {limit}"))
        }
        error => error,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use biscuit_auth::{
        Algorithm, BlockBuilder, KeyPair, PrivateKey,
        builder::{MapKey, Predicate, Rule, Term as Value, fact, int, string, var},
    };

    use super::*;

    fn key() -> KeyPair {
        KeyPair::from(&PrivateKey::from_bytes(&[1; 32], Algorithm::Ed25519).unwrap())
    }

    fn token() -> Biscuit {
        Biscuit::builder()
            .fact(fact("subject", &[string("agent://a")]))
            .unwrap()
            .fact(fact("origin", &[string("repo://r")]))
            .unwrap()
            .build(&key())
            .unwrap()
    }

    /// Decodes and verifies a token as the kernel does.
    fn open(token: &str) -> Result<Vec<Block>, KernelError> {
        let encoded = Encoded::decode(Envelope::decode(token, MAX_BLOCKS)?)?;
        let biscuit = Biscuit::from(encoded.bytes(), key().public()).map_err(format)?;
        encoded.read(&biscuit)
    }

    fn append(biscuit: &Biscuit, facts: Vec<biscuit_auth::builder::Fact>) -> Biscuit {
        let block = facts
            .into_iter()
            .fold(BlockBuilder::new(), |block, fact| block.fact(fact).unwrap());
        biscuit.append(block).unwrap()
    }

    fn text(biscuit: &Biscuit) -> String {
        biscuit.to_base64().unwrap()
    }

    /// Appends a block that Biscuit's builders do not make, signed as any holder can: with the key
    /// the token carries.
    fn append_encoded(biscuit: &Biscuit, block: &schema::Block) -> String {
        let mut token = schema::Biscuit::decode(biscuit.to_vec().unwrap().as_slice()).unwrap();
        let Some(schema::proof::Content::NextSecret(secret)) = &token.proof.content else {
            panic!("the token is sealed");
        };
        let holder = KeyPair::from(&PrivateKey::from_bytes(secret, Algorithm::Ed25519).unwrap());
        let next = KeyPair::new_with_algorithm(Algorithm::Ed25519);
        let block = block.encode_to_vec();
        let mut signed = block.clone();
        signed.extend((next.algorithm() as i32).to_le_bytes());
        signed.extend(next.public().to_bytes());
        token.blocks.push(schema::SignedBlock {
            block,
            next_key: next.public().to_proto(),
            signature: holder.sign(&signed).unwrap().to_bytes().to_vec(),
            external_signature: None,
            version: None,
        });
        token.proof.content = Some(schema::proof::Content::NextSecret(
            next.private().to_bytes().to_vec(),
        ));
        base64::encode_config(token.encode_to_vec(), base64::URL_SAFE)
    }

    #[test]
    fn facts_come_back_as_they_were_signed() {
        let appended = append(
            &token(),
            vec![fact(
                "note",
                &[string(r#"a"); check if false; note("b"#), int(7)],
            )],
        );
        let blocks = open(&text(&appended)).unwrap();
        assert_eq!(blocks.len(), 2);
        assert!(blocks.iter().all(|block| block.external_key.is_none()));
        assert_eq!(
            blocks[0].facts,
            vec![
                Fact {
                    name: "subject".into(),
                    terms: vec![Term::Str("agent://a".into())]
                },
                Fact {
                    name: "origin".into(),
                    terms: vec![Term::Str("repo://r".into())]
                },
            ]
        );
        // The string that closes its own quotes is one term, not three facts and a check.
        assert_eq!(
            blocks[1].facts,
            vec![Fact {
                name: "note".into(),
                terms: vec![
                    Term::Str(r#"a"); check if false; note("b"#.into()),
                    Term::Int(7)
                ]
            }]
        );
    }

    #[test]
    fn a_rule_is_a_rule_whatever_its_predicates_are_called() {
        let disguised = Rule::new(
            Predicate::new("ok(1); //".to_owned(), vec![int(1)]),
            vec![Predicate::new("origin".to_owned(), vec![var("a")])],
            vec![],
            vec![],
        );
        let appended = token()
            .append(BlockBuilder::new().rule(disguised).unwrap())
            .unwrap();
        let error = open(&text(&appended)).unwrap_err().to_string();
        assert!(
            error.contains("block 1") && error.contains("facts only"),
            "{error}"
        );
    }

    #[test]
    fn a_token_is_read_up_to_the_longest_length() {
        let padded = |padding: usize| {
            text(&append(
                &token(),
                vec![fact("note", &[string(&"x".repeat(padding))])],
            ))
        };
        // Four characters carry three bytes.
        let padding = 100_000 + (MAX_LENGTH - padded(100_000).len()) / 4 * 3;
        let fits = (0..3)
            .map(|more| padded(padding + more))
            .rfind(|token| token.len() == MAX_LENGTH)
            .unwrap();
        assert_eq!(open(&fits).unwrap().len(), 2);
        let over = padded(padding + 3);
        assert_eq!(over.len(), MAX_LENGTH + 4);
        let error = open(&over).unwrap_err().to_string();
        assert!(error.contains("524292 characters long"), "{error}");
    }

    #[test]
    fn a_token_names_no_key_but_ed25519_keys() {
        let p256 = KeyPair::new_with_algorithm(Algorithm::Secp256r1);
        let subject = || fact("subject", &[string("agent://a")]);
        let note = || BlockBuilder::new().fact(subject()).unwrap();
        let root = token();
        let cosigned = root
            .third_party_request()
            .unwrap()
            .create_block(&p256.private(), note())
            .unwrap();
        // The key for the next block, in the authority block and in a holder's, and a co-signer's.
        let tokens = [
            (
                0,
                Biscuit::builder()
                    .fact(subject())
                    .unwrap()
                    .build_with_key_pair(&key(), SymbolTable::new(), &p256),
            ),
            (1, root.append_with_keypair(&p256, note())),
            (1, root.append_third_party(p256.public(), cosigned)),
        ];
        for (index, token) in tokens {
            let token = text(&token.unwrap());
            assert!(Biscuit::from_base64(&token, key().public()).is_ok());
            let error = open(&token).unwrap_err().to_string();
            assert!(
                error.contains(&format!("block {index} ")) && error.contains("not an Ed25519 key"),
                "{error}"
            );
        }
    }

    #[test]
    fn a_block_carries_facts_up_to_the_limit_and_nothing_else() {
        let notes = |count: usize| {
            text(&append(
                &token(),
                (0..count)
                    .map(|i| fact("note", &[int(i64::try_from(i).unwrap())]))
                    .collect(),
            ))
        };
        assert_eq!(open(&notes(MAX_FACTS)).unwrap()[1].facts.len(), MAX_FACTS);
        let error = open(&notes(MAX_FACTS + 1)).unwrap_err().to_string();
        assert!(
            error.contains("block 1") && error.contains("901 facts"),
            "{error}"
        );

        let plain = schema::Block {
            symbols: vec!["a string no fact names".into()],
            context: None,
            version: Some(3),
            facts: vec![],
            rules: vec![],
            checks: vec![],
            scope: vec![],
            public_keys: vec![],
        };
        assert_eq!(open(&append_encoded(&token(), &plain)).unwrap().len(), 2);
        let rule = schema::Rule {
            head: schema::Predicate {
                name: 0,
                terms: vec![],
            },
            body: vec![],
            expressions: vec![],
            scope: vec![],
        };
        let others = [
            schema::Block {
                rules: vec![rule.clone()],
                ..plain.clone()
            },
            schema::Block {
                checks: vec![schema::Check {
                    queries: vec![rule],
                    kind: None,
                }],
                ..plain.clone()
            },
            schema::Block {
                scope: vec![schema::Scope {
                    content: Some(schema::scope::Content::ScopeType(
                        schema::scope::ScopeType::Previous.into(),
                    )),
                }],
                ..plain.clone()
            },
            schema::Block {
                public_keys: vec![key().public().to_proto()],
                ..plain
            },
        ];
        for other in others {
            let error = open(&append_encoded(&token(), &other))
                .unwrap_err()
                .to_string();
            assert!(
                error.contains("block 1") && error.contains("facts only"),
                "{other:?}: {error}"
            );
        }
    }

    #[test]
    fn every_symbol_table_is_limited_and_a_holder_shares_the_authority_blocks() {
        // One fact that names `count` strings of its own.
        let naming = |tag: &str, count: usize| {
            let terms = (0..count)
                .map(|i| string(&format!("{tag}{i}")))
                .collect::<Vec<_>>();
            vec![fact("subject", &terms)]
        };
        let root = token();
        let listed = Encoded::decode(Envelope::decode(&text(&root), MAX_BLOCKS).unwrap())
            .unwrap()
            .shared
            .current_offset();
        let left = MAX_STRINGS - listed;

        // Two blocks of one holder fill the table together.
        let half = append(&root, naming("a", left / 2));
        let full = append(&half, naming("b", left - left / 2));
        assert_eq!(open(&text(&full)).unwrap().len(), 3);
        let over = append(&half, naming("b", left - left / 2 + 1));
        let error = open(&text(&over)).unwrap_err().to_string();
        assert!(
            error.contains("block 2") && error.contains("4097 strings"),
            "{error}"
        );

        // A third-party block has a table of its own.
        let third_party = |biscuit: &Biscuit, count: usize| {
            let block = BlockBuilder::new()
                .fact(naming("c", count).remove(0))
                .unwrap();
            let signer = key();
            let response = biscuit
                .third_party_request()
                .unwrap()
                .create_block(&signer.private(), block)
                .unwrap();
            text(
                &biscuit
                    .append_third_party(signer.public(), response)
                    .unwrap(),
            )
        };
        // `subject` is one of its strings.
        assert_eq!(open(&third_party(&full, MAX_STRINGS - 1)).unwrap().len(), 4);
        let error = open(&third_party(&root, MAX_STRINGS))
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("block 1") && error.contains("4097 strings"),
            "{error}"
        );
    }

    #[test]
    fn a_string_counts_each_time_a_fact_names_it() {
        let long = "x".repeat(64 * 1024);
        let limit = usize::try_from(MAX_TEXT).unwrap() / long.len();
        let numbers = |times: usize| 0..i64::try_from(times).unwrap();
        let note = |term: Value| vec![fact("note", &[term])];
        // As a term of one fact, or as the name of several.
        let term = |times: usize| vec![fact("note", &vec![string(&long); times])];
        let name = |times: usize| {
            numbers(times)
                .map(|i| fact(&long, &[int(i)]))
                .collect::<Vec<_>>()
        };
        // In a list, in lists in a set, and as the values and the keys of maps.
        let list = |times: usize| note(Value::Array(vec![string(&long); times]));
        let set = |times: usize| {
            let lists = numbers(times).map(|i| Value::Array(vec![string(&long), int(i)]));
            note(Value::Set(lists.collect()))
        };
        let values = |times: usize| {
            let entries = numbers(times).map(|i| (MapKey::Integer(i), string(&long)));
            note(Value::Map(entries.collect()))
        };
        let keys = |times: usize| {
            let maps = numbers(times)
                .map(|i| Value::Map(iter::once((MapKey::Str(long.clone()), int(i))).collect()));
            note(Value::Array(maps.collect()))
        };
        for naming in [
            &term as &dyn Fn(usize) -> Vec<_>,
            &name,
            &list,
            &set,
            &values,
            &keys,
        ] {
            let fits = text(&append(&token(), naming(limit - 1)));
            assert_eq!(open(&fits).unwrap().len(), 2);
            let over = text(&append(&token(), naming(limit)));
            assert!(over.len() < MAX_LENGTH / 2);
            let error = open(&over).unwrap_err().to_string();
            assert!(error.contains("bytes of text"), "{error}");
        }
    }

    #[test]
    fn what_decodes_is_what_biscuit_decodes() {
        let genuine = text(&token());
        let bytes = genuine.as_bytes();
        let unpadded = genuine.trim_end_matches('=').to_owned();
        let mut variants = vec![
            String::new(),
            genuine.clone(),
            unpadded.clone(),
            format!("{unpadded}="),
            format!("{unpadded}=="),
            format!("{unpadded}==="),
            format!("{genuine}\n"),
            format!(" {genuine}"),
            format!("{genuine}A"),
            format!("{genuine}AAAA"),
            genuine.replace('-', "+").replace('_', "/"),
            format!("{}é{}", &genuine[..8], &genuine[10..]),
        ];
        for cut in 1..5 {
            variants.push(genuine[..genuine.len() - cut].to_owned());
        }
        // Every last symbol, including those whose unused bits are not zero.
        for last in b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_+/=" {
            let mut variant = unpadded.clone().into_bytes();
            if let Some(symbol) = variant.last_mut() {
                *symbol = *last;
            }
            variants.push(String::from_utf8(variant).unwrap());
        }
        for at in (0..bytes.len()).step_by(7) {
            let mut variant = bytes.to_vec();
            variant[at] = if variant[at] == b'A' { b'B' } else { b'A' };
            variants.push(String::from_utf8(variant).unwrap());
        }
        for variant in variants {
            match (
                Biscuit::from_base64(&variant, key().public()),
                open(&variant),
            ) {
                (Ok(_), Ok(_)) => {}
                (Err(theirs @ error::Token::Base64(_)), Err(ours)) => {
                    assert_eq!(ours.to_string(), format!("crypto error: {theirs}"));
                }
                (Err(_), Err(_)) => {}
                (theirs, ours) => panic!(
                    "{variant:?}: Biscuit {}, the kernel {}",
                    if theirs.is_ok() { "accepts" } else { "refuses" },
                    if ours.is_ok() { "accepts" } else { "refuses" },
                ),
            }
        }
    }
}
