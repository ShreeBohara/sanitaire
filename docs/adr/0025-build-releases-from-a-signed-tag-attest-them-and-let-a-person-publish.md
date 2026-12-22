---
title: "ADR-0025: Build releases from a signed tag, attest them, and let a person publish"
description: A signed tag starts one workflow that tests, builds and attests the binaries and prepares a draft release, which a person publishes. The recommended install checks who built the installer before running it.
---

**Status:** proposed · 2026-12-22

## Context
- **Nothing has been released.** Claude Code users should get 0.1.0 as a binary, with one command, and
  be able to check it. The guard decides what an agent may do, so a swapped binary is worse than none.
- **Release Please does not fit.** It proposes 1.0.0 and changes only the changelog, so
  `sanitaire --version` would say 0.0.0. It needs a repository setting that lets workflows open pull
  requests, and CI does not run on those unless we store an access token.

## Decision
- **Version.** `Cargo.toml` holds it. `just release-version 0.1.0` changes every copy: nine
  dependency entries, two lock files and four scan fixtures. That goes through a normal pull request.
  The Python and TypeScript packages stay at 0.0.0 until they are published.
- **Start.** `just release-tag` replaces Release Please, with no setting and no token. It checks that
  the commit is on `main` and passed `CI OK`, then pushes the signed tag `v0.1.0`.
- **Workflow.** The tag starts `release.yml`. A person checks the draft's files with
  `gh attestation verify`, then publishes it.

  | Job | What it does | What its token allows |
  |---|---|---|
  | build, one per system | checks the tag, tests, builds, compares `--version` with the tag | reading |
  | package | stops if a file is missing, writes checksums and the installer, tries it | reading |
  | attest | signs a GitHub build attestation for every file | signing |
  | publish | creates a draft release | writing releases |

- **Systems.** Linux x64 and arm64, macOS arm64 and Windows x64. Others, Intel Macs included, build
  with `cargo install --git`.
  - **Linux** gets one static file per processor. It ran on all 14 container images tried. A normal
    build made in a Debian 12 container ran on 8: not on Alpine, Ubuntu 20.04 or Debian 11, which
    Claude Code supports.
  - **macOS** is not notarized, which needs a paid Apple account. **Windows** is not signed.
- **Install.** GitHub's `gh`, logged in, checks that this repository's workflow built the installer.
  The installer holds the SHA-256 of every archive, so that one check covers them all.

  ```sh
  gh release download -R ShreeBohara/sanitaire -p install.sh --clobber &&
    gh attestation verify install.sh -R ShreeBohara/sanitaire && sh install.sh
  ```

  It puts one file in `~/.local/bin` and names the next step, `sanitaire guard install`. On Windows it
  runs in Git Bash. Without `gh`, `curl … | sh` works too, but then nothing checks the installer
  itself, and the docs will say so.
- **Dry run.** A pull request that touches the release files runs build and package. It tries to
  install a tampered archive, which must fail, and keeps the files and the exact release command.
  Signing leaves a public record and publishing needs write access, so neither runs there. A tag like
  `v0.1.0-rc.1` can rehearse both, and ends in a draft that only the owner sees.

## If the workflow or an action is compromised
- There is no stored secret to steal: each job's token ends with the job.
- Only GitHub's own actions run, pinned by commit, and no caches, which other workflows can write.
- No job can both run our code and sign or publish. A file changed after signing fails the check.
- **What remains:** a bad dependency or commit on `main` is built and attested like any other. An
  attestation says where a file was built, not that it is safe. Whoever takes over the owner's account
  can release too, but leaves a public trace.

## Alternatives
- **Homebrew tap:** the one-command form needs a second repository. Homebrew checks a hash, not who
  built the file, and does not cover Windows. Later.
- **Claude Code plugin marketplace:** works from this repository, but its docs give no way to ship a
  binary per system, and a plugin's programs are not on the PATH of the terminal where people
  approve. Later, as a thin plugin for an installed binary.
- **dist (cargo-dist):** its workflow gives every job write access, and installs dist with
  `curl … | sh`.

## Consequences
- We maintain two recipes, one workflow and one installer. Release Please's three files go.
- In a static Linux program the main thread seems to have little stack left, so Cedar refuses to
  evaluate and the guard blocks every action. The command line must therefore run on a thread with a
  fixed stack. With that, all 365 tests pass.
- The static file takes about 2 ms longer to hold a push (4.7 against 2.9 ms on x64). Ordinary calls
  take no longer.
- **The owner decides, all free:** immutable releases, turned on before the first one, so that a
  published tag and its files cannot change; rules that protect `main` and `v*` tags; the tag itself;
  and publishing the draft.
