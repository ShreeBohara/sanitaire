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

## The recommended way

You need [`gh`](https://cli.github.com), GitHub's program for the terminal, logged in with
`gh auth login`. On Windows, use Git Bash.

```sh
gh release download -R ShreeBohara/sanitaire -p install.sh --clobber &&
  gh attestation verify install.sh -R ShreeBohara/sanitaire --cert-identity-regex \
    '^https://github.com/ShreeBohara/sanitaire/.github/workflows/release.yml@refs/tags/v[0-9.]+$' &&
  sh install.sh
```

The second command is the check. It fails unless a signed public record says that this repository's
release workflow built `install.sh` from a version tag, which only the project's owner can push. If
it fails, nothing runs. The installer holds the SHA-256 of every archive and refuses any other, so
that one check covers the program as well.

It puts one file in `~/.local/bin`, and tells you if your terminal does not look there.

## Without a logged-in gh

Download the archive for your system, and compare its SHA-256 with the one in the release. Put your
system's archive in the first line:

```sh
archive=sanitaire-aarch64-apple-darwin.tar.gz
release=https://github.com/ShreeBohara/sanitaire/releases/latest/download
curl -fL -O "$release/$archive" -O "$release/SHA256SUMS"
grep "$archive" SHA256SUMS | shasum -a 256 --check
```

The last line has to say `OK`. Where there is no `shasum`, `sha256sum -c` does the same, and
PowerShell has `Get-FileHash`. Then unpack the program into a folder that your terminal looks in. On
Windows it is called `sanitaire.exe`.

```sh
mkdir -p ~/.local/bin && tar -xzf "$archive" -C ~/.local/bin sanitaire
```

**This proves less than the recommended way.** It shows that you have the file that is on the
release page. It does not show who built that file: anyone who could replace the archive there could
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

To update, install it again. An installer that is older than your version stops, because an old
release is as validly signed as a new one. If you do want version 0.1.0 back, add `v0.1.0` after
`gh release download`, and `--version 0.1.0` after `sh install.sh`.

To remove it, take the guard out of Claude Code's settings first:

```sh
sanitaire guard uninstall
rm ~/.local/bin/sanitaire
```

The guard's log and approvals stay in `~/.sanitaire` until you delete that folder.

## Build it yourself

This works on other systems too, such as Macs with an Intel processor. You need
[Rust](https://rustup.rs) and a C compiler.

```sh
cargo install --locked --git https://github.com/ShreeBohara/sanitaire sanitaire-cli
```
