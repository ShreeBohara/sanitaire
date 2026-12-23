//! Delegation tokens (§5.5). An input is verified as a whole token, from its text and from its
//! encoding, and as a hop of a genuine delegation, co-signed by a trusted kernel, so the verifier
//! sees signed blocks of any shape. Verification must fail cleanly or return facts, never panic,
//! and never accept a block that carries rules or checks.
#![no_main]

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::LazyLock,
};

use biscuit_auth::{Biscuit, KeyPair};
use libfuzzer_sys::fuzz_target;
use sanitaire_kernel::{delegation, token};
use sanitaire_schema::{Binding, Grant, Hlc, NodeId};

static KERNEL: LazyLock<KeyPair> = LazyLock::new(|| token::keypair_from_seed(&[3; 32]).unwrap());

static ROOT: LazyLock<Biscuit> = LazyLock::new(|| {
    let token = delegation::mint(
        &KERNEL,
        &token::keypair_from_seed(&[4; 32]).unwrap(),
        &delegation::Root {
            principal: &NodeId("spiffe://example.org/user/alice".to_owned()),
            actor: &NodeId("spiffe://example.org/agent/a".to_owned()),
            grants: &[Grant {
                action: "*".to_owned(),
                resource: "*".to_owned(),
            }],
            // A binding, so that a hop's narrower grants reach the verifier's narrowing of it.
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
    .unwrap();
    Biscuit::from_base64(token, KERNEL.public()).unwrap()
});

fuzz_target!(
    init: sanitaire_fuzz::check_signatures(&ROOT, KERNEL.public(), &KERNEL),
    |data: &[u8]| {
        let roots = [KERNEL.public()];
        let domains = BTreeMap::new();
        let trust = delegation::Trust {
            roots: &roots,
            kernels: &roots,
            domains: &domains,
        };
        let revoked = BTreeSet::new();
        let verify = |token: &str| delegation::verify(token, &trust, 2, &revoked);

        if let Ok(text) = std::str::from_utf8(data) {
            let _ = verify(text);
        }
        let _ = verify(&sanitaire_fuzz::token(data));

        let Some(appended) = sanitaire_fuzz::append(&ROOT, data, Some(&KERNEL)) else {
            return;
        };
        let verified = verify(&appended);
        assert!(
            !(sanitaire_fuzz::carries_logic(data) && verified.is_ok()),
            "a co-signed block with rules or checks was accepted"
        );
    }
);
