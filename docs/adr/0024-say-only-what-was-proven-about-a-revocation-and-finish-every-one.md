---
title: "ADR-0024: Say only what was proven about a revocation, and finish every one"
description: A receipt separates credentials a probe saw dead from ones that only expired, names the incident that caused it, and never counts a probe that did not run. The secret a probe needs is kept until the revocation ends.
---

**Status:** accepted · 2026-12-22

## Context
ADR-0015 counts a revocation only when a calibrated probe shows the credential dead. Reading the code
against that rule, we found places where it does not hold:
- **Expiry is recorded as a probe.** When a GitHub token's secret has been erased after its expiry,
  the broker writes a verified probe that never ran. The receipt then counts as complete.
- **A revocation can stay open for good.** If GitHub accepted the revocation but no probe settled it
  before expiry, the secret needed to probe is erased.
- **A receipt can name the wrong cause.** It names the first agent the session ever fenced.

## Decision

### What a receipt may claim
- **Each revoked credential has one outcome.**

  | Outcome | Meaning | Closed | Counts as proof |
  | --- | --- | --- | --- |
  | proven dead | a calibrated probe ran and saw it dead | yes | yes |
  | expired | its issuer's expiry passed, and no probe saw it dead | yes | no |
  | cannot be revoked | the backend has no revocation: rotate it | yes | no |
  | open | none of these yet | no | no |

  Only the first makes a receipt complete. The others leave it valid but incomplete, and the verifier
  says which credentials and why. Nothing records a probe that did not run: closing without proof is
  its own event, `revocation_closed`. It changes no kernel state and no decision. A reader that meets
  an event kind it does not know refuses the log; it never skips the entry.
- **Keep the sealed secret until there is proof.** A GitHub token's secret is erased when a probe sees
  it dead, or 24 hours after it expires, whichever is first. So a real probe can still settle it after
  expiry. The secret of an expired token is worth nothing to a thief.
- **One last probe before erasing, however late.** If it does not see the credential live, the
  revocation closes as expired. The same happens if that probe cannot run, because the backend, its key
  or the secret is gone. A live probe from before the expiry does not prevent that; the receipt
  reports it. If any probe sees the credential live after its expiry, the broker keeps the secret,
  keeps probing and warns the user.
- **A late probe proves less, and says so.** A credential first seen dead after its expiry may have
  died of old age. The receipt says that the revocation itself was not shown to work.
- **Only the issuer's own answer counts.** The grant records which server issued the credential: the
  GitHub API's address, or OpenBao's address and namespace. If `broker.toml` names another one later,
  the broker neither revokes nor probes there, and says so. The revocation stays open until a day
  after the expiry, and then closes as expired. A "dead" answer must also be in the server's own
  words, and the same server must then grant a control request: the App's own installation for GitHub,
  the broker's own token for OpenBao. Otherwise a proxy that refuses everything would be proof. The
  broker makes the control request at issue too, and refuses a credential it could never prove dead.
- **State the window, from the log.** The credential may have worked from the request until the first
  dead probe, or until its expiry if there was none. The request's time is the log's, not the time the
  broker picked it up. A live probe after the request is reported as a fact: it did still work then.
  If the clock was set back, the receipt says that the window cannot be measured.
- **One receipt per incident.** An incident is one fence, or one operator's request. The kernel writes
  the state change that caused a request on the request itself, as `cause`; nothing is inferred from
  the order of the log. The receipt follows it back to the untrusted source. An operator's request has
  no cause and no patient zero, so both fields are optional. Completeness covers that incident, and
  other open revocations are listed apart. The bundle still carries the whole log, because a cut log
  cannot show that nothing relevant was left out.
- **The whole receipt is signed,** with the key that signs the log's checkpoints. The checkpoint covers
  only the log, so an incomplete receipt could take the claims of a complete one from the same session
  and pass. The broker can read that key wherever it writes receipts, for the guard and the gateway.
- **Old receipts are refused.** The format becomes `sanitaire.receipt/v2`. The verifier refuses v1 and
  says why: its probes may not have run. Nothing was released, so there is no second reader.
- **Say it is still working as soon as a probe sees it.** Notices and `status` say so after the first
  live probe, not the twelfth. The twelfth adds the advice to rotate what minted it.
- **Exit codes follow what is recorded,** not what this run did. For one session, `broker revoke` and
  `broker verify` exit 0 only if every revocation in its log is proven dead, whoever did the work. For
  all sessions, `broker verify` exits 0 only if none is open; one closed without proof is listed but
  does not fail, or a single expired token would fail the command for good. An error exits 1.

### Where credentials really derive from one another
- **In what we ship, only `broker issue --from` links two issued credentials.** We looked for others:
  - *Token exchange* trades a delegation token for a credential minted from the configured root. No
    credential is handed over, so none is derived.
  - *A subagent's MCP server* that the parent already runs shares the parent's launcher and its one
    credential. One defined for the subagent alone has its own launcher, and its own credential.
  - *OpenBao tokens* are all minted by the broker's own token, so they are siblings there.
    `--from` is a link we record, not one OpenBao knows.
- **So we record no new links, and do not claim cascades are common.** What holds for every session is
  that each credential the broker issued to it is revoked, each with its own outcome. Parents go first when an operator
  chained them. What a holder mints with its own OpenBao token is OpenBao's to revoke: we neither see
  nor probe it.

## Consequences
- **Fewer receipts are complete,** and the ones that are mean it.
- **A sealed GitHub secret stays on disk for up to 25 hours,** 24 of them after its expiry, and longer
  if a probe saw it live after that, or if the broker does not run to erase it.
- **A receipt tells its reader about the whole session:** file paths, hosts, issue addresses and every
  decision. Commands that hand the user a receipt say so.
- **A server is known by its address.** Another one put behind the same address, which also accepts the
  broker's own token or key, would still be believed.
- **Losing the broker's own access costs proof.** If the App's key or the broker's OpenBao token stops
  working, no probe counts until it is replaced.
- **GitHub behavior is tested against a fake only.** CI tests OpenBao against a real server.

## Alternatives considered
- **Count expiry as proof.** Expiry is the issuer's promise. The threat model does not take a
  backend's word, so a receipt should not either.
- **Erase the secret at expiry, as today,** and close as expired. Simpler, but it gives up proof that
  one more probe would provide.
- **Recompute every field of a receipt instead of signing it.** The log does not hold the policy's hash,
  and a genuine claim about another incident would still pass.
- **Infer the cause from the event just before the request.** It is wrong after a release followed by an
  operator's request, and when two agents are fenced together.
- **Record a link from each exchanged credential to the delegator's.** It would make cascades common
  and untrue: revoking one does not follow from revoking the other.
