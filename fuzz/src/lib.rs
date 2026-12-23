//! What the targets for tokens share. From one input they make a whole token, and a block of any
//! content that is signed as whoever appends it would sign it, so that the checks behind the
//! signatures see that content too.

use std::sync::LazyLock;

use biscuit_auth::{
    Algorithm, Biscuit, BlockBuilder, KeyPair, PrivateKey, PublicKey, builder, error,
    format::schema::{self, proof},
};
use prost::Message;
use serde_json::Value;

/// The key the token names for the block after the last one. It is fixed, so that an input always
/// gives the same token.
static NEXT: LazyLock<KeyPair> =
    LazyLock::new(|| KeyPair::from(&PrivateKey::from_bytes(&[5; 32], Algorithm::Ed25519).unwrap()));

/// A token with this encoding, as text.
pub fn token(encoding: &[u8]) -> String {
    base64::encode_config(encoding, base64::URL_SAFE)
}

/// `token` with one more block, signed by its holder, and by `signer` too if there is one.
///
/// The input describes the block: facts as JSON, such as
/// `[["hop", 2, 0, "kernel"], ["may", "call_tool", "tool://x"]]`, which the fuzzer changes easily,
/// or else the block's own encoding, which can be of any kind, well-formed or not.
pub fn append(token: &Biscuit, input: &[u8], signer: Option<&KeyPair>) -> Option<String> {
    match (facts(input), signer) {
        (None, _) => append_encoded(token, input, signer),
        (Some(block), None) => token
            .append_with_keypair(&NEXT, block)
            .and_then(|token| token.to_base64())
            .ok(),
        (Some(block), Some(signer)) => token
            .third_party_request()
            .and_then(|request| request.create_block(&signer.private(), block))
            .and_then(|block| {
                let next = KeyPair::from(&NEXT.private());
                token.append_third_party_with_keypair(signer.public(), block, next)
            })
            .and_then(|token| token.to_base64())
            .ok(),
    }
}

/// Whether the input is the encoding of a block that carries more than facts.
pub fn carries_logic(input: &[u8]) -> bool {
    facts(input).is_none()
        && schema::Block::decode(input).is_ok_and(|block| {
            !block.rules.is_empty() || !block.checks.is_empty() || !block.scope.is_empty()
        })
}

/// Fails if [`append`] signs a block of either form in a way that Biscuit does not verify. Every
/// input would then be refused for its signature, and the targets would test nothing else.
pub fn check_signatures(token: &Biscuit, root: PublicKey, signer: &KeyPair) {
    let encoded = schema::Block {
        version: Some(5),
        ..schema::Block::default()
    };
    for input in [br#"[["may", "x", 1]]"#.as_slice(), &encoded.encode_to_vec()] {
        for signer in [None, Some(signer)] {
            let appended = append(token, input, signer).expect("the block is signed");
            let read = Biscuit::from_base64(&appended, root).expect("the signatures verify");
            assert_eq!(read.block_count(), token.block_count() + 1);
            assert_eq!(
                read.external_public_keys().pop().flatten(),
                signer.map(KeyPair::public)
            );
        }
    }
}

fn facts(input: &[u8]) -> Option<BlockBuilder> {
    let rows = serde_json::from_slice::<Vec<Vec<Value>>>(input).ok()?;
    rows.iter().try_fold(BlockBuilder::new(), |block, row| {
        let (name, terms) = row.split_first()?;
        let terms = terms.iter().map(term).collect::<Vec<_>>();
        block.fact(builder::fact(name.as_str()?, &terms)).ok()
    })
}

/// Strings and integers are the terms that tokens use. The others stand for those they do not.
fn term(value: &Value) -> builder::Term {
    match value {
        Value::String(text) => builder::string(text),
        Value::Number(number) => number
            .as_i64()
            .map_or(builder::Term::Null, builder::Term::Integer),
        Value::Bool(value) => builder::boolean(*value),
        Value::Array(items) => builder::Term::Array(items.iter().map(term).collect()),
        Value::Null | Value::Object(_) => builder::Term::Null,
    }
}

/// Signs `block` as Biscuit's specification says, without looking at it as Biscuit's own functions
/// do. The key that a holder signs with is in the token.
fn append_encoded(token: &Biscuit, block: &[u8], signer: Option<&KeyPair>) -> Option<String> {
    let mut token = schema::Biscuit::decode(&*token.to_vec().ok()?).ok()?;
    let Some(proof::Content::NextSecret(secret)) = &token.proof.content else {
        return None;
    };
    let holder = KeyPair::from(&PrivateKey::from_bytes(secret, Algorithm::Ed25519).ok()?);
    let previous = &token.blocks.last().unwrap_or(&token.authority).signature;
    let sign = |key: &KeyPair, parts: &[&[u8]]| -> Result<Vec<u8>, error::Format> {
        Ok(key.sign(&parts.concat())?.to_bytes().to_vec())
    };

    let version = 1_u32.to_le_bytes();
    let next = NEXT.public();
    let algorithm = (next.algorithm() as i32).to_le_bytes();
    let next_key = next.to_bytes();
    let mut signed: Vec<&[u8]> = vec![
        b"\0BLOCK\0\0VERSION\0",
        &version,
        b"\0PAYLOAD\0",
        block,
        b"\0ALGORITHM\0",
        &algorithm,
        b"\0NEXTKEY\0",
        &next_key,
        b"\0PREVSIG\0",
        previous,
    ];
    let external = match signer {
        None => None,
        Some(signer) => Some(schema::ExternalSignature {
            signature: sign(
                signer,
                &[
                    b"\0EXTERNAL\0\0VERSION\0",
                    &version,
                    b"\0PAYLOAD\0",
                    block,
                    b"\0PREVSIG\0",
                    previous,
                ],
            )
            .ok()?,
            public_key: signer.public().to_proto(),
        }),
    };
    if let Some(external) = &external {
        signed.extend([b"\0EXTERNALSIG\0".as_slice(), &external.signature]);
    }
    let signature = sign(&holder, &signed).ok()?;

    token.blocks.push(schema::SignedBlock {
        block: block.to_vec(),
        next_key: next.to_proto(),
        signature,
        external_signature: external,
        version: Some(1),
    });
    token.proof.content = Some(proof::Content::NextSecret(
        NEXT.private().to_bytes().to_vec(),
    ));
    Some(self::token(&token.encode_to_vec()))
}
