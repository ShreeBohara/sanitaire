# Working on Sanitaire

For any coding agent (Codex, Claude Code, Cursor, Copilot, Gemini, Jules, Aider and the rest) and for
people. Short on purpose: think for yourself, and keep this file true.

## Start here

1. `STATUS.md`: where the project stands, what is paused, the plan, and how to decide.
2. `docs/roadmap.md` for the phase checklist, `docs/adr/` for decisions, `specs/semantics/` for the
   formal semantics, and `docs/threat-model.md` for what the system defends against.
3. `CONTRIBUTING.md` for setup and the ground rules.

## Commands

- `just setup` once, then `just ci`. It runs lint, the tests in Rust, Python and TypeScript, the
  codegen drift check, the TLA+ model check, the scan and the docs build. Run it before saying
  anything is done.
- `just eval` runs the evaluations, with no model calls. MCPHunt needs its traces; see `STATUS.md`.
- Toolchains: rustup (pinned in `rust-toolchain.toml`), uv, Node 22.12+ with pnpm, just, and Java
  11+. On macOS, a Homebrew `rustc` can shadow rustup's: put `/opt/homebrew/opt/rustup/bin` first on
  `PATH`.

## Rules

- **Wire types change in Rust only:** edit `crates/schema`, then run `just codegen`.
- **Semantics before code.** Changes to labels, the gate, containment or revocation start in the
  semantics, the TLA+ model or an ADR.
- **Honest numbers.** Measure every claim. Report what fails as plainly as what works. Never tune a
  defense to a benchmark's specifics.
- **Git:**
  - Work on a branch and merge into `main` with `--no-ff`.
  - Use Conventional Commits, signed, from the GitHub no-reply address that this repository's git
    config already sets.
  - Push after CI passes.
- **Ask the owner first** before downloads, paid API calls, new accounts, or publishing anything
  outside the repository. Keep infrastructure at zero cost: free tiers, bring your own key.
- **No secrets or personal data** in code, tests, logs or docs. Test credentials are fake, and look
  it.
- **Docs:** plain, short sentences. Cite repository paths as code. Link only to URLs that exist.

## Before you build

Don't just execute the plan. For each milestone, spend a little time looking for a better way:
- newer standards (MCP, AuthZEN, SPIFFE, OAuth);
- recent papers;
- maintained libraries;
- other projects solving the same problem.

Choose what is best for the project, and record why: an ADR for design choices.

## UI

UI is a first-class track: clean, fast, efficient, modern and accessible. Set performance budgets
before building, and measure against them. See `STATUS.md`.

## When you stop

Update `STATUS.md`: what changed, what is paused and how to resume it, what you learned, and what
you would do next. The next agent may be a different model with none of your context.
