//! Provenance tokens (§5.4). An input is verified as a whole token, from its text and from its
//! encoding, and as a block appended to a genuine token. Verification must fail cleanly, never
//! panic. A block that no trusted kernel signed changes nothing the token says. One that a trusted
//! kernel signed never makes its label less strict, nor changes what another kernel endorsed.
#![no_main]

use std::{collections::BTreeSet, sync::LazyLock};

use biscuit_auth::{Biscuit, KeyPair};
use libfuzzer_sys::fuzz_target;
use sanitaire_kernel::{KernelError, label::flows_to, token};
use sanitaire_schema::{Confidentiality, Endorsement, Hlc, Integrity, Label, NodeId, TokenFacts};

static KERNEL: LazyLock<KeyPair> = LazyLock::new(|| token::keypair_from_seed(&[3; 32]).unwrap());
static STRANGER: LazyLock<KeyPair> = LazyLock::new(|| token::keypair_from_seed(&[4; 32]).unwrap());

/// A genuine token, and what it says.
static GENUINE: LazyLock<(Biscuit, TokenFacts)> = LazyLock::new(|| {
    let at = |wall_ms| Hlc {
        wall_ms,
        logical: 0,
        node: "kernel".to_owned(),
    };
    let label = Label {
        integrity: Integrity::Untrusted,
        confidentiality: Confidentiality::Internal,
        origins: BTreeSet::from([NodeId("feed://web/issue".to_owned())]),
        endorsements: vec![Endorsement {
            id: "e1".to_owned(),
            sink: "tool://npm/publish".to_owned(),
            validator: "semver".to_owned(),
            fields: vec!["version".to_owned()],
            expires: at(9),
        }],
    };
    let token = token::mint(&KERNEL, &NodeId("agent://a".to_owned()), &label, &at(1)).unwrap();
    let facts = verify(&token).unwrap();
    (Biscuit::from_base64(token, KERNEL.public()).unwrap(), facts)
});

fn verify(token: &str) -> Result<TokenFacts, KernelError> {
    let kernels = [KERNEL.public()];
    token::verify(token, &kernels, &kernels)
}

fuzz_target!(
    init: sanitaire_fuzz::check_signatures(&GENUINE.0, KERNEL.public(), &KERNEL),
    |data: &[u8]| {
        if let Ok(text) = std::str::from_utf8(data) {
            let _ = verify(text);
        }
        let _ = verify(&sanitaire_fuzz::token(data));

        let (genuine, says) = &*GENUINE;
        let with = |signer| {
            let token = sanitaire_fuzz::append(genuine, data, signer)?;
            let facts = verify(&token).ok()?;
            assert!(
                !sanitaire_fuzz::carries_logic(data),
                "a block with rules or checks was accepted"
            );
            Some(facts)
        };
        // Whoever holds the token can append a block, alone or signed with any key of their own.
        for signer in [None, Some(&*STRANGER)] {
            if let Some(mut facts) = with(signer) {
                facts.revocation_ids.truncate(1);
                assert_eq!(&facts, says, "a holder's block changed what the token says");
            }
        }
        if let Some(facts) = with(Some(&KERNEL)) {
            assert!(
                flows_to(&says.label, &facts.label),
                "a forwarding kernel's block made the label less strict"
            );
            assert!(
                facts.label.endorsements.contains(&says.label.endorsements[0]),
                "a forwarding kernel's block changed what another endorsed"
            );
        }
    }
);
