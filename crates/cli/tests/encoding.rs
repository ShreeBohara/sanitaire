//! `sanitaire` reads and writes tokens only in their binary form (semantics §5.4).
//! `crates/kernel/tests/encoding.rs` says the same of the kernel alone.

// On Windows a program's symbols are in a separate file.
#![cfg(unix)]
#![allow(clippy::expect_used)]

#[path = "../../kernel/tests/support/mod.rs"]
mod support;

#[test]
fn sanitaire_reads_tokens_only_in_their_binary_form() {
    support::assert_reads_no_datalog(env!("CARGO_BIN_EXE_sanitaire").as_ref());
}
