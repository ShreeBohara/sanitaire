---
title: "ADR-0025: Build releases from a signed tag, attest them, and let a person publish"
description: A signed tag starts one workflow that builds, tries and attests the binaries and prepares a draft release, which a person publishes. The recommended install checks who built the installer before running it.
---

**Status:** accepted · 2026-12-22

## Context
Nothing has been released. Claude Code users should get 0.1.0 as a binary, with one command, and be
able to check it. The guard decides what an agent may do, so a swapped binary is worse than none.

## Decision
- **Version.** `Cargo.toml` holds it. `just release-version 0.1.0` changes every copy: the
  workspace's dependency entries, two lock files and the scan fixtures. That goes through a normal
  pull request. The Python and TypeScript packages stay at 0.0.0 until they are published.
- **Start.** `just release-tag` checks that the commit is on `main`, that CI passed there, and that
  nobody tried this version before. Then it signs and pushes the tag `v0.1.0`.
- **A number is used once.** If a try fails or its draft is thrown away, the next try gets a new
  number, always. The signature stays public, and the signed files stay on the workflow run for 90
  days, so a second build with the same number would pass the same checks. The recipe refuses a
  number that had a run already, and the workflow refuses it once the signing job has started.
- **Release Please goes,** because it needs a repository setting before it can open its pull
  request, would propose 1.0.0 first, and leaves `sanitaire --version` at 0.0.0.
- **Workflow.** The tag starts `release.yml`. A person checks the draft it leaves, then publishes
  it.

  | Job | What it does | What its token allows |
  |---|---|---|
  | build, one per system | tests, builds, checks that the program needs nothing installed | reading |
  | package | checks the tag, takes only what the build jobs made, writes the checksums and the installer | reading |
  | try, one per system | installs the result, runs the guard's self-test, sees a changed archive refused | nothing |
  | attest | takes only what `package` made, signs a GitHub build attestation for every file | signing |
  | draft | takes only what `package` made, creates a draft release | writing releases |

- **Systems.** Linux x64 and arm64, macOS arm64 and Windows x64. Others, Intel Macs included, build
  with `cargo install --git`.
  - **Linux** gets one static file per processor. It ran on all 14 container images tried. A normal
    build made in a Debian 12 container ran on 8: not on Alpine, Ubuntu 20.04 or Debian 11, which
    Claude Code supports.
  - **Windows** gets a program with the C runtime inside. Without that, it would start only where
    Microsoft's Visual C++ package is installed. GitHub's machines have it, so `try` would not
    notice. `standalone.py` does: it stops a build that asks for more than its system brings.
  - **macOS** is not notarized, which needs a paid Apple account. **Windows** is not signed.
- **Licenses.** Each archive holds our license and those of the libraries inside the program: some
  300 from crates.io, Rust's standard library and, on Linux, the C library musl. Most of them ask
  for that. The Windows program also contains parts of Microsoft's C runtime, and `NOTICES.txt` says
  that they stay under Microsoft's license terms. `notices.py` collects the texts that cargo, Rust's
  toolchain and Ubuntu's musl package already have, so the build needs no other tool. It stops if a
  library has no text, unless that library may be used under the Apache License 2.0, as ours is. CI
  checks this for every pull request, so it is noticed when a library comes in, not at the next
  release.
- **Install.** GitHub's `gh`, logged in, checks that this repository's release workflow built the
  installer from a version tag. The installer holds the SHA-256 of every archive, so that one check
  covers them all. A new folder keeps the user's own files out of it.

  ```sh
  (folder=$(mktemp -d) && cd "$folder" &&
    gh release download -R ShreeBohara/sanitaire -p install.sh &&
    gh attestation verify install.sh -R ShreeBohara/sanitaire --cert-identity-regex \
      '^https://github\.com/ShreeBohara/sanitaire/\.github/workflows/release\.yml@refs/tags/v[0-9.]+$' &&
    sh install.sh)
  ```

  It puts one file in `~/.local/bin` and names the next step, `sanitaire guard install`. On
  Windows it runs in Git Bash. An older installer passes the same check, so it stops if it finds a
  newer version, unless the user names the older one.
- **`gh` has to be 2.93.0 or later.** Before that, the check sent the user's GitHub token to a server
  that should not get it. Later versions repaired three faults in `--signer-repo`,
  `--signer-workflow` and `--source-ref`
  ([one](https://github.com/cli/cli/security/advisories/GHSA-mm27-mwq9-fr5g),
  [two](https://github.com/cli/cli/security/advisories/GHSA-wjmr-j3rp-mh2g),
  [three](https://github.com/cli/cli/security/advisories/GHSA-4mq3-hpgx-9cx8)). They do not touch us:
  the command uses none of these options, and `gh` takes its `--cert-identity-regex` as it is.
- **Install without a logged-in `gh`.** People download the installer and `SHA256SUMS`, and compare
  them. That proves less, and `docs/install.md` says so: the installer is the one on the release
  page, whoever built it.
- **Update.** Claude Code may start the guard at any moment. So the installer makes the new program
  ready next to the old one, and one rename replaces it. Windows cannot do that while the program is
  in use, so people end their sessions there first. After every update they run `guard install` again,
  because Claude Code keeps running the copy that ran it last.
- **Claude Code.** The guard needs 2.1.295 or later. Older versions let a call through when the
  guard's hook fails or times out.
- **Dry run.** A pull request that touches the release files runs every job up to `try`, and keeps
  the files. Signing leaves a public record and a draft needs write access, so neither runs there. A
  tag like `v0.1.0-rc.1` can rehearse both, and ends in a draft that only the owner sees.

## If the workflow or an action is compromised
- There is no stored secret to steal: each job's token ends with the job.
- Only GitHub's own actions run, pinned by commit, and no caches, which other workflows can write.
- No job can both run our code and sign or draft. A file changed after signing fails the check.
- **Files on their way between jobs.** Jobs pass files on as artifacts, and any job of the run can
  replace those. So the checksums travel as job outputs, and every job compares its files with them
  first. If one is missing, extra or changed, `attest` signs nothing and `draft` drafts nothing. Each
  system has a build job of its own, because the jobs of a matrix can overwrite each other's outputs.
- **What remains:**
  - A bad dependency, build tool or commit on `main` is built and attested like any other, and so is
    whatever a build job makes after somebody took it over. An attestation says where a file was
    built, not that it is safe. The tools on GitHub's machines are not pinned, nor is the
    `musl-tools` package that the Linux builds add.
  - The checksums help only as long as GitHub lets a job set no outputs but its own. That is how it is
    documented. We have not tried to break it.
  - Every branch and tag brings its own copy of the workflow, so the check inside it catches
    mistakes, not attackers. Against them, a repository rule lets only the owner create tags, and
    the install command accepts only what was signed for a version tag.
  - Whoever takes over the owner's account can release too, but leaves a public trace.

## Alternatives
- **Homebrew tap:** the one-command form needs a second repository. Homebrew checks a hash, not who
  built the file, and does not cover Windows. Later.
- **Claude Code plugin marketplace:** works from this repository, but its docs give no way to ship a
  binary per system, and a plugin's programs are not on the PATH of the terminal where people
  approve. Later, as a thin plugin for an installed binary.
- **dist (cargo-dist):** its workflow gives every job write access, and installs dist with
  `curl … | sh`.
- **A GitHub environment that asks a reviewer before signing:** the tagged commit could leave it out
  of its own copy of the workflow.

## Consequences
- We maintain two recipes, one script, one workflow and one installer.
- In a static Linux program the main thread seems to have little stack left, so Cedar refuses to
  evaluate and the guard blocks every action. The command line therefore runs on a thread with a
  fixed stack. With that, every test passes. One of them checks that the guard still blocks when
  that thread cannot start.
- The static file takes about 2 ms longer to hold a push (4.7 against 2.9 ms on x64). Ordinary calls
  take no longer.
- **The owner's steps** are in `docs/releasing.md`, all free: immutable releases, turned on before
  the first one, so that a published tag and its files cannot change; rules for `main` and for
  tags; the tag itself; and publishing the draft.
