---
title: Install
description: Get the sanitaire program, and check who built it before you run it.
---

> **There is no release yet.** Until 0.1.0 is out, [build it yourself](#build-it-yourself).

`sanitaire` is one program that you run in a terminal. There is a ready-made one for:

| System | Archive |
|---|---|
| macOS on Apple silicon | `sanitaire-aarch64-apple-darwin.tar.gz` |
| Linux on x64 | `sanitaire-x86_64-unknown-linux-musl.tar.gz` |
| Linux on arm64 | `sanitaire-aarch64-unknown-linux-musl.tar.gz` |
| Windows on x64 | `sanitaire-x86_64-pc-windows-msvc.tar.gz` |

The program needs nothing else installed. Each archive also holds the licenses: ours in `LICENSE`,
and those of the libraries inside the program in `NOTICES.txt` and `RUST-NOTICES.html`.

## The recommended way

You need [`gh`](https://cli.github.com), GitHub's program for the terminal. **Before you use it here,
`gh --version` has to say 2.93.0 or later:** during the check below, older ones
[sent your GitHub token to a server that should not get it](https://github.com/cli/cli/security/advisories/GHSA-8xvp-7hj6-mcj9).
Ubuntu 24.04 and Debian 13 come with an older one, and GitHub has
[newer packages for Linux](https://github.com/cli/cli/blob/trunk/docs/install_linux.md).

Then log in with `gh auth login`, and run this. On Windows, use Git Bash.

```sh
(folder=$(mktemp -d) && cd "$folder" &&
  gh release download -R ShreeBohara/sanitaire -p install.sh &&
  gh attestation verify install.sh -R ShreeBohara/sanitaire --cert-identity-regex \
    '^https://github\.com/ShreeBohara/sanitaire/\.github/workflows/release\.yml@refs/tags/v[0-9.]+$' &&
  sh install.sh)
```

`gh attestation verify` is the check. It fails unless a signed public record says that this
repository's release workflow built `install.sh` from a version tag, which only the project's owner
can push. If it fails, nothing runs. The installer holds the SHA-256 of every archive and refuses
any other, so that one check covers the program as well.

The download goes to a new temporary folder, so it replaces none of your files. The installer puts
one file in `~/.local/bin`, and tells you if your terminal does not look there.

## Without a logged-in gh

```sh
(folder=$(mktemp -d) && cd "$folder" &&
  release=https://github.com/ShreeBohara/sanitaire/releases/latest/download &&
  curl -fsSL -O "$release/install.sh" -O "$release/SHA256SUMS" &&
  grep install.sh SHA256SUMS | $(command -v shasum || echo sha256sum) -c &&
  sh install.sh)
```

This compares the installer's SHA-256 with the one in the release, and runs the installer only if
they match. It uses `shasum` or `sha256sum`, whichever your system has.

**This proves less than the recommended way.** It shows that you have the installer that is on the
release page. It does not show who built it: anyone who could replace the installer there could
replace `SHA256SUMS` too.

## Guard Claude Code

```sh
sanitaire guard install
sanitaire guard doctor
```

Then restart Claude Code. [sanitaire guard](guard.md) explains what changes.

**The guard needs Claude Code 2.1.295 or later.** Older versions let a call through when the guard's
hook fails or times out. `claude --version` shows which one you have, and `claude update` gets the
newest.

## Update or remove it

To update:

1. **On Windows, end your Claude Code sessions first.** A program that is in use cannot be replaced
   in one step there.
2. **Install it again,** in either way. The new program takes the old one's place in one step, so
   Claude Code's hooks always find a complete one.
3. **Run `~/.local/bin/sanitaire guard install` again,** and restart Claude Code. Its hooks run the
   copy that you last ran `guard install` with. That may be an older one somewhere else, such as one
   from `cargo install`.

An installer that is older than your version stops, because an old release is as validly signed as a
new one. If you do want version 0.1.0 back, add `--version 0.1.0` after `sh install.sh`, and
`v0.1.0` after `gh release download`. Without `gh`, write `releases/download/v0.1.0` in place of
`releases/latest/download`.

To remove it, take the guard out of Claude Code's settings first:

```sh
sanitaire guard uninstall && rm ~/.local/bin/sanitaire
```

The guard's log and approvals stay in `~/.sanitaire` until you delete that folder.

## Build it yourself

This works on other systems too, such as Macs with an Intel processor. You need
[Rust](https://rustup.rs) and a C compiler.

```sh
cargo install --locked --git https://github.com/ShreeBohara/sanitaire sanitaire-cli
```
