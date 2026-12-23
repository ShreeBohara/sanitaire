//! The kernel reads and writes tokens only in their binary form: a block printed as Datalog is not
//! always the block that was signed (semantics §5.4). The test in `crates/cli/tests/encoding.rs`
//! says the same of the whole `sanitaire` program.

// On Windows a program's symbols are in a separate file.
#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod support;

use std::hint::black_box;

use sanitaire_kernel::{Kernel, delegation, token};

#[test]
fn the_kernel_reads_tokens_only_in_their_binary_form() {
    // Every way into the token code: the JSON API, which the Python and Node packages consist of,
    // and the functions themselves. Naming a function here puts it in this program, with
    // everything that it can call.
    black_box(Kernel::from_json as fn(_) -> _);
    black_box(Kernel::handle_json as fn(_, _) -> _);
    black_box(token::keypair_from_seed as fn(_) -> _);
    black_box(token::parse_public_key as fn(_) -> _);
    black_box(token::mint as fn(_, _, _, _) -> _);
    black_box(token::append_hop as fn(_, _, _, _, _) -> _);
    black_box(token::verify as fn(_, _, _) -> _);
    black_box(delegation::mint as fn(_, _, _) -> _);
    black_box(delegation::delegate as fn(_, _, _, _, _, _, _) -> _);
    black_box(delegation::verify as fn(_, _, _, _) -> _);
    support::assert_reads_no_datalog(&std::env::current_exe().unwrap());
}
