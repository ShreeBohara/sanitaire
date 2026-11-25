//! Delegation tokens (§5.5). Arbitrary strings are verified as tokens, and arbitrary Datalog is
//! appended as a hop co-signed by a trusted kernel, so the verifier sees signed blocks of any
//! shape. Verification must fail cleanly or return facts, never panic, and never accept a block
//! that carries rules or checks.
#![no_main]

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::LazyLock,
};

use biscuit_auth::{Biscuit, BlockBuilder, KeyPair};
use libfuzzer_sys::fuzz_target;
use sanitaire_kernel::{delegation, token};
use sanitaire_schema::{Binding, Grant, Hlc, NodeId};

static KERNEL: LazyLock<KeyPair> = LazyLock::new(|| token::keypair_from_seed(&[3; 32]).unwrap());

static ROOT: LazyLock<String> = LazyLock::new(|| {
    delegation::mint(
        &KERNEL,
        &token::keypair_from_seed(&[4; 32]).unwrap(),
        &delegation::Root {
            principal: &NodeId("spiffe://example.org/user/alice".to_owned()),
            actor: &NodeId("spiffe://example.org/agent/a".to_owned()),
            grants: &[Grant {
                action: "*".to_owned(),
                resource: "*".to_owned(),
            }],
            // A binding, so mutations of the root reach the verifier's reading of them.
            bindings: &[Binding {
                action: "call_tool".to_owned(),
                resource: "tool://mail/*".to_owned(),
                argument: "to".to_owned(),
                values: vec![
                    sanitaire_kernel::value::reference(&serde_json::json!("boss@example.com"))
                        .unwrap(),
                ],
            }],
            issued: &Hlc {
                wall_ms: 1,
                logical: 0,
                node: "kernel".to_owned(),
            },
            expires_ms: i64::MAX as u64,
            max_depth: delegation::MAX_DEPTH,
        },
    )
    .unwrap()
});

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let roots = [KERNEL.public()];
    let domains = BTreeMap::new();
    let trust = delegation::Trust {
        roots: &roots,
        kernels: &roots,
        domains: &domains,
    };
    let revoked = BTreeSet::new();
    let _ = delegation::verify(text, &trust, 2, &revoked);

    let Ok(block) = BlockBuilder::new().code(text) else {
        return;
    };
    let logic = !block.rules.is_empty() || !block.checks.is_empty() || !block.scopes.is_empty();
    let Ok(root) = Biscuit::from_base64(&*ROOT, KERNEL.public()) else {
        return;
    };
    let Ok(response) = root
        .third_party_request()
        .and_then(|request| request.create_block(&KERNEL.private(), block))
    else {
        return;
    };
    let Ok(appended) = root
        .append_third_party(KERNEL.public(), response)
        .and_then(|token| token.to_base64())
    else {
        return;
    };
    let verified = delegation::verify(&appended, &trust, 2, &revoked);
    assert!(
        !(logic && verified.is_ok()),
        "a co-signed block with rules or checks was accepted"
    );
});
