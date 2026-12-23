//! What a program built from this workspace contains, read from its symbols.

use std::{path::Path, process::Command};

/// Fails if `program` contains any function that reads Datalog written as text.
///
/// The linker leaves out every function that nothing in a program can call. So if there is one in
/// the program, something can call it, whether or not a test does.
pub(crate) fn assert_reads_no_datalog(program: &Path) {
    // `nm` comes with the linker that built the program.
    let listed = Command::new("nm").arg(program).output().expect("nm runs");
    assert!(
        listed.status.success(),
        "{}",
        String::from_utf8_lossy(&listed.stderr)
    );
    let symbols = String::from_utf8_lossy(&listed.stdout);
    let functions = |path: &str| {
        symbols
            .lines()
            .filter(|line| line.contains(path))
            .collect::<Vec<_>>()
    };
    // Mangled names spell out each part of a path after its length.
    assert!(
        !functions("12biscuit_auth").is_empty(),
        "{} lists no function of Biscuit, so its symbols cannot show what it contains",
        program.display()
    );
    let readers = functions("14biscuit_parser6parser");
    assert!(
        readers.is_empty(),
        "{} can read Datalog written as text. Tokens are read and written only in their binary \
         form (semantics §5.4): build facts from their terms instead. It contains {} functions \
         for it, among them:\n{}",
        program.display(),
        readers.len(),
        readers[..readers.len().min(5)].join("\n")
    );
}
