# Contributing to Sanitaire

Thanks for your interest. Sanitaire is pre-alpha, so the most valuable contributions right now are
**reviews of the design**:
- [the semantics](specs/semantics/semantics-v0.1.md)
- [the TLA+ model](specs/tla/README.md)
- [the threat model](docs/threat-model.md)
- [the ADRs](docs/adr)

Open an issue with the section you are questioning.

## Setup

You need rustup, [uv](https://docs.astral.sh/uv/), Node 22.12+ with pnpm, [just](https://just.systems)
and Java 11+.

```bash
just setup
just ci
```

`just ci` runs the linters, the tests in three languages, the codegen drift check, the TLA+ model
check and its witnesses, the scan and the docs build. It also needs `actionlint` and `zizmor`. CI runs
more: the broker against a real OpenBao, the ContextForge plugin against ContextForge's plugin
framework (cpex), a compile check of the fuzz targets, a check that every library comes with its
license, and the tests on Linux, macOS and Windows.

## Ground rules

- **Wire types change in Rust only.** Edit `crates/schema`, then run `just codegen`; never hand-edit
  `schemas/`, `fixtures/`, `python/sdk/src/sanitaire/schema.py` or `ts/schema/src/generated.ts`.
  Every new event variant needs a fixture; the tests enforce this.
- **Semantics before code.** Behavior changes to labels, the gate, containment or revocation start as
  a change to the semantics, the TLA+ model (with a witness for any new invariant), or an ADR.
- **No test gets a time limit under a second.** That includes the time a test gives our code to
  finish something. GitHub's Intel Macs, where pull requests are tested, sometimes stand still for up
  to 0.4 seconds, and a test with less time then fails by chance.
- **Commits and pull request titles** follow
  [Conventional Commits](https://www.conventionalcommits.org) (`feat:`, `fix:`, `docs:`…). Release
  notes list the pull requests by title.
- **Security issues** go through private reporting. See [SECURITY.md](SECURITY.md).

By contributing, you agree that your contributions are licensed under the Apache-2.0 license.
