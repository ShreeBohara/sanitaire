---
title: Releasing
description: The owner's checklist for a release, in order.
---

These steps are for the repository's owner, and all of them are free.
[ADR-0025](adr/0025-build-releases-from-a-signed-tag-attest-them-and-let-a-person-publish.md) says
why releases work this way.

## Once, before the first release

In the repository's **Settings** on GitHub:

1. **Make releases unchangeable.** General → Releases → **Enable release immutability**. It covers
   only what you publish afterwards.
2. **Protect the tags.** Rulesets → New ruleset → **New tag ruleset**. Set it to **Active**, target
   all tags, and choose **Restrict creations**, **Restrict updates** and **Restrict deletions**. Add
   **Repository admin** to the bypass list. The install command trusts whatever was signed for a
   version tag, so nobody else may create one.
3. **Protect `main`.** **New branch ruleset**, active, for the default branch, with **Restrict
   deletions** and **Block force pushes**. Require the status check `CI OK` too if you merge with
   GitHub's button. It would refuse a merge made on your computer, which CI has not seen yet.

## For each release

1. **Set the version** on a branch: `just release-version 0.1.0`. The first time, also remove the
   notes in `README.md`, `SECURITY.md` and `docs/install.md` that say there is no release yet.
2. **Open a pull request.** Besides CI it runs **Release**, which builds the files and tries them on
   every system, but signs nothing. Merge it when both pass.
3. **Wait for `CI OK` on `main`.** GitHub sometimes has no Mac for a job, and closes it without
   running it. **Re-run failed jobs** is then enough, here and in step 5.
4. **Push the tag:** `git switch main && git pull && just release-tag`. It checks the
   commit, asks you once, then signs and pushes `v0.1.0`.
5. **Wait for the Release run.** It ends with a draft on the Releases page that only you can see.
6. **Check the draft's files.** Both commands have to succeed:

   ```sh
   gh release download v0.1.0 -R ShreeBohara/sanitaire -D /tmp/v0.1.0 && cd /tmp/v0.1.0
   gh attestation verify SHA256SUMS -R ShreeBohara/sanitaire --source-ref refs/tags/v0.1.0 \
     --signer-workflow ShreeBohara/sanitaire/.github/workflows/release.yml &&
     shasum -a 256 --check SHA256SUMS
   ```
7. **Write the notes, then publish.** The draft lists only pull requests, so say in a few lines what
   the version does. Publishing is final: afterwards only the title and the notes can change.
8. **Install it** with the command in [Install](install.md), as anyone would.

## If something goes wrong

- **Before you publish,** nothing is final. Delete the draft and the tag
  (`git push --delete origin v0.1.0 && git tag --delete v0.1.0`), fix `main`, and start
  again at step 3.
- **After you publish,** release a new version, and say in the old one's notes what is wrong with
  it.

A pull request cannot rehearse the signing and the draft. To see those once before the real thing,
release `0.1.0-rc.1` in the same way up to step 6, then delete the draft.
