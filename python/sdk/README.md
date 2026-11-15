# sanitaire (Python SDK)

Pre-alpha. Today this package ships only the wire types in `sanitaire.schema`, generated from the
Rust source of truth in `crates/schema`. Framework adapters and the kernel bindings arrive in later
phases — see the repository's `docs/roadmap.md`.

Do not edit `src/sanitaire/schema.py` by hand; run `just codegen` from the repository root.
