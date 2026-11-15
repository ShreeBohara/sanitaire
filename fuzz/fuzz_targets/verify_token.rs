//! Arbitrary strings as provenance tokens. Verification must fail cleanly, never panic.
#![no_main]

use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use sanitaire_kernel::token;

static ROOTS: LazyLock<Vec<token::PublicKey>> =
    LazyLock::new(|| vec![token::keypair_from_seed(&[3; 32]).unwrap().public()]);

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = token::verify(text, &ROOTS, &ROOTS);
    }
});
