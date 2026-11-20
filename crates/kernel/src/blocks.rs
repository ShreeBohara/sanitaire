//! Reads a Biscuit's blocks from their protobuf encoding, never from printed Datalog.
//!
//! Biscuit prints names and strings without escaping them, so a block read back through its
//! printed source is not always the block that was signed. A rule whose head predicate is named
//! `ok(1); //` prints as the fact `ok(1);` followed by a comment, and a string that closes its own
//! quotes prints as several terms. Every check the kernel makes on a token's blocks reads the
//! decoded protobuf instead: the same bytes, decoded by the same schema, that Biscuit verified.

use std::iter;

use biscuit_auth::{
    Biscuit, PublicKey,
    datalog::{self, SymbolTable},
    format::{convert, schema},
};
use prost::Message;

use crate::KernelError;

/// Most blocks a token may have: its authority block and one per hop.
pub(crate) const MAX_BLOCKS: usize = 64;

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

/// Reads every block of a token whose signatures have already been verified.
///
/// # Errors
/// Fails if the token has more than [`MAX_BLOCKS`] blocks, if any block carries rules, checks or
/// scopes (kernels write only facts), or if a block does not decode.
pub(crate) fn read(biscuit: &Biscuit) -> Result<Vec<Block>, KernelError> {
    let count = biscuit.block_count();
    if count > MAX_BLOCKS {
        return Err(KernelError::Crypto(format!(
            "token has {count} blocks; at most {MAX_BLOCKS} are read"
        )));
    }
    let bytes = biscuit.to_vec().map_err(format)?;
    let token = schema::Biscuit::decode(bytes.as_slice()).map_err(format)?;
    let decoded = iter::once(&token.authority)
        .chain(token.blocks.iter())
        .map(|signed| schema::Block::decode(signed.block.as_slice()).map_err(format))
        .collect::<Result<Vec<_>, _>>()?;
    if decoded.len() != count {
        return Err(KernelError::Crypto(
            "the token's blocks do not decode consistently".to_owned(),
        ));
    }
    let external = (0..count)
        .map(|index| biscuit.block_external_key(index).map_err(format))
        .collect::<Result<Vec<_>, _>>()?;
    for (index, block) in decoded.iter().enumerate() {
        if !block.rules.is_empty() || !block.checks.is_empty() || !block.scope.is_empty() {
            return Err(KernelError::Crypto(format!(
                "block {index} of the token carries rules or checks; kernel tokens carry facts only"
            )));
        }
    }
    // The authority block and blocks the holder appended share one symbol table; a third-party
    // block has its own (Biscuit 3.1 and later).
    let mut shared = SymbolTable::new();
    for (block, key) in decoded.iter().zip(&external) {
        if key.is_none() {
            shared
                .extend(&SymbolTable::from(block.symbols.clone()).map_err(format)?)
                .map_err(format)?;
        }
    }
    decoded
        .iter()
        .zip(external)
        .map(|(block, external_key)| {
            let own;
            let symbols = if external_key.is_some() {
                own = SymbolTable::from(block.symbols.clone()).map_err(format)?;
                &own
            } else {
                &shared
            };
            let facts = block
                .facts
                .iter()
                .map(|fact| read_fact(fact, symbols))
                .collect::<Result<Vec<_>, _>>()?;
            Ok(Block {
                external_key,
                facts,
            })
        })
        .collect()
}

fn read_fact(fact: &schema::Fact, symbols: &SymbolTable) -> Result<Fact, KernelError> {
    let fact = convert::proto_fact_to_token_fact(fact).map_err(format)?;
    let name = symbols.print_symbol(fact.predicate.name).map_err(format)?;
    let terms = fact
        .predicate
        .terms
        .iter()
        .map(|term| match term {
            datalog::Term::Str(index) => symbols.print_symbol(*index).map(Term::Str),
            datalog::Term::Integer(value) => Ok(Term::Int(*value)),
            _ => Ok(Term::Other),
        })
        .collect::<Result<Vec<_>, _>>()
        .map_err(format)?;
    Ok(Fact { name, terms })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use biscuit_auth::{
        Algorithm, BlockBuilder, KeyPair,
        builder::{Predicate, Rule, fact, int, string, var},
    };

    use super::*;

    fn token(key: &KeyPair) -> Biscuit {
        Biscuit::builder()
            .fact(fact("subject", &[string("agent://a")]))
            .unwrap()
            .fact(fact("origin", &[string("repo://r")]))
            .unwrap()
            .build(key)
            .unwrap()
    }

    #[test]
    fn facts_come_back_as_they_were_signed() {
        let key = KeyPair::new_with_algorithm(Algorithm::Ed25519);
        let appended = token(&key)
            .append(
                BlockBuilder::new()
                    .fact(fact(
                        "note",
                        &[string(r#"a"); check if false; note("b"#), int(7)],
                    ))
                    .unwrap(),
            )
            .unwrap();
        let blocks = read(&appended).unwrap();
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
        let key = KeyPair::new_with_algorithm(Algorithm::Ed25519);
        let disguised = Rule::new(
            Predicate::new("ok(1); //".to_owned(), vec![int(1)]),
            vec![Predicate::new("origin".to_owned(), vec![var("a")])],
            vec![],
            vec![],
        );
        let appended = token(&key)
            .append(BlockBuilder::new().rule(disguised).unwrap())
            .unwrap();
        let error = read(&appended).unwrap_err().to_string();
        assert!(
            error.contains("block 1") && error.contains("facts only"),
            "{error}"
        );
    }
}
