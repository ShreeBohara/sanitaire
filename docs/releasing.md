---
title: Releasing
description: The owner's checklist for a release, in order.
---

These steps are for the repository's owner, and all of them are free.
[ADR-0025](adr/0025-build-releases-from-a-signed-tag-attest-them-and-let-a-person-publish.md) says
why releases work this way.

## Once, before the first release

On your computer, you need `gh` 2.93.0 or later. [Install](install.md) says why.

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
4. **Hear about known holes in libraries.** Advanced Security → enable **Dependabot alerts** and
   **Dependabot security updates**. Without them, Dependabot only looks for new versions once a
   month.
5. **Let people report a weakness in private.** Advanced Security → **Private vulnerability
   reporting** → **Enable**. `SECURITY.md` sends people to the button **Report a vulnerability**,
   which GitHub shows only then.

## For each release

1. **Set the version** on a branch: `just release-version 0.1.0`. The first time, also remove the
   notes in `README.md`, `SECURITY.md` and `docs/install.md` that say there is no release yet, and
   let the README send people to [Install](install.md) instead of building from source.
2. **Open a pull request.** Besides CI it runs **Release**, which builds the files and tries them on
   every system, but signs nothing. Merge it when both pass.
3. **Wait until all of CI has passed on `main`, the Mac included.** Pull requests run at most the
   Rust tests on a Mac. The Python and TypeScript tests run on one only here. Allow an hour or more,
   and merge nothing else until the tag is pushed: a newer push to `main` ends this run. It needs a
   Mac, and GitHub often has none free. From 19 to 22 December 2026 it gave up on nearly half of the
   Mac jobs, after 15 to 67 minutes. Then use **Re-run failed jobs**.
4. **Push the tag:** `git switch main && git pull && just release-tag`. It asks you once, then signs
   and pushes `v0.1.0`. It refuses a commit that has not passed step 3, and a number that was tried
   before.
5. **Wait for the Release run.** It ends with a draft on the Releases page that only you can see. It
   needs a Mac twice, and it can lose one as in step 3. Nothing is signed or drafted then, and
   **Re-run failed jobs** continues from there.
6. **Check the draft's files.** This has to end with `OK` for five files:

   ```sh
   (tag=v0.1.0 && folder=$(mktemp -d) && cd "$folder" &&
     gh release download "$tag" -R ShreeBohara/sanitaire &&
     gh attestation verify SHA256SUMS -R ShreeBohara/sanitaire --cert-identity \
       "https://github.com/ShreeBohara/sanitaire/.github/workflows/release.yml@refs/tags/$tag" &&
     shasum -a 256 --check SHA256SUMS)
   ```
7. **Write the notes, then publish.** The draft lists only pull requests, so say in a few lines what
   the version does. Once it is published, the files and the tag are final. You can still change the
   title, the notes, and whether it counts as the latest release or as a pre-release.
8. **Install it** with the command in [Install](install.md), as anyone would.

## If something goes wrong

- **GitHub refuses the tag.** Nothing has started. Fix what it complains about, and run
  `just release-tag` again.
- **The Release run loses a machine or its connection,** in any job. **Re-run failed jobs**
  continues with the files that are there. **Re-run all jobs** would build new ones, so the workflow
  refuses it once `Attest` has started.
- **The run fails for another reason, or you do not want its draft.** Take a new number, always.
  Delete the draft if there is one, keep the tag, and start at step 1 with the next number: after
  0.1.0 comes 0.1.1. The old one may be signed already, and that stays public. For 90 days, anyone
  with a GitHub account can also download the signed files from the run. A second build with the same
  number would pass the same checks, so `just release-tag` refuses it.
- **You find a mistake after publishing.** First edit the release and mark it as a pre-release. That
  is the quickest way to stop the install command from handing it out. Then release a new version,
  and say in the old one's notes what is wrong with it. You can also delete a release, but its tag
  name can never be used again.

A pull request cannot rehearse the signing and the draft. To see those once before the real thing,
release `0.1.0-rc.1` in the same way up to step 6, but keep the notes about there being no release
yet. Then delete the draft. That number is used up too, so the next rehearsal is `0.1.0-rc.2`.
