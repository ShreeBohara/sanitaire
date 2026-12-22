---
title: "ADR-0015: Broker credentials below the model, and prove every revocation"
description: The broker issues short-lived credentials only to clean holders, revokes a holder's whole derivation closure when it is fenced, and counts a revocation only when a probe that could tell live from dead shows it dead.
---

**Status:** accepted · 2026-11-19. Amended by ADR-0024: what counts as proof, one receipt per incident, and how
long a secret is kept.

## Context
Phase 3's guard keeps credentials away from exposed sessions, but only for credentials it sees
being read: a key file, `gh auth token`, an environment variable. When a session holding one
becomes exposed, the kernel requests its revocation (the fence, semantics §4.3), and all the guard
can do is tell the user to rotate it. Nothing revokes anything, and nothing shows that a revoked
credential stopped working.

"Revoke" is not "revoked", for three reasons:
- **Derived credentials survive their parent.** A GitHub App installation token minted alongside
  another keeps working when the other is revoked; GitHub has no token hierarchy. OpenBao revokes
  a token's children with it, but only for children minted from that token.
- **Revocation takes effect eventually.** Caches and replicas keep honoring a credential after the
  call that revoked it returns.
- **A probe can be wrong in the comfortable direction.** An OpenBao token created without the
  `default` policy gets `403` from `lookup-self` while it is still live; we hit this while
  checking the API against OpenBao 2.7.3. AWS `sts:GetCallerIdentity` succeeds even under an
  explicit deny, so it can never show that a session was revoked. A probe that fails for a live
  credential "verifies" every revocation.

Brokers holding credentials for agents have failed in two instructive ways. A breach of Composio's
broker exposed more than ten thousand stored credentials, and ContextForge let a client header
override the upstream credential the gateway was meant to inject.

## Decision
- **Issue below the model, from backends that can revoke.** The broker mints short-lived,
  narrowly scoped credentials: OpenBao tokens with chosen policies and a TTL, and GitHub App
  installation tokens limited to named repositories and permissions. AWS STS follows. The secret
  goes to the tool runtime (a process environment, git's credential protocol), never into model
  context. A static secret from the environment is supported for development only, and is never
  reported as revoked.
- **Issuing is a decision in the holder's kernel.** Each issued credential is its own `credential`
  node, `derives`-linked from the configured credential it was minted under, and the holder
  obtains it through `request_credential`. An exposed, infected or quarantined holder is refused.
  The broker holds the session's lock across the mint, so the session cannot become exposed
  between the decision and the credential existing. Because each grant is its own node, fencing a
  holder revokes that holder's grants and what was derived from them, not every grant minted
  under the same configuration.
- **Revoke the closure, parents first, with the broker's own authority.** The kernel's fence
  already lists the closure in dependency order (semantics §8.2). The broker revokes each member
  with its own authority (its OpenBao token, its GitHub App key), never by asking the holder.
- **Count a revocation only when a calibrated probe shows it dead.** Every grant is probed once
  when it is issued, and must answer "live"; a backend whose probe cannot tell live from dead for
  that credential refuses to issue it. After revoking, the broker probes with backoff until the
  probe answers "dead", or the budget runs out and the grant stays pending. Only "dead" records
  `revocation_probed` with `verified: true`. The time from request to verification is the zombie
  window, and it is reported. Probes are per backend:
  - OpenBao: `lookup-accessor` with the broker's token, `200` while live and
    `400 invalid accessor` once revoked. No copy of the token is needed.
  - GitHub: `GET /installation/repositories` with the token itself, `200` while live and `401`
    once revoked.
- **Keep secrets only while revocation needs them.** OpenBao revokes and probes by accessor, so
  the broker keeps no OpenBao secret at all. A GitHub installation token can only be revoked with
  itself, so it is kept, sealed with ChaCha20-Poly1305 under a key derived from the guard's key
  seed and bound to its grant, and erased once its revocation is verified or it expires. A holder
  never supplies, names or overrides the upstream credential.
- **Receipts are the evidence log.** Revocation requests and probes are events in the holder's
  hash-chained log. A receipt bundles the log up to a signed checkpoint with a `Receipt` naming
  the probes. Anyone holding the guard's checkpoint public key can verify it offline: that the
  chain links, that the signature is valid, that the revoked set is closed under `derives`, that
  parents were requested before children, that every high-sensitivity credential the holder held
  was revoked, and that every revocation has a verified probe.

## Consequences
- **INV-1 becomes checkable outside the kernel.** "No exposed node holds a live high-sensitivity
  credential" used to mean "revocation was requested". With the broker, it means a probe showed
  each one dead, and a third party can check that from the receipt.
- **Exposed sessions get no broker credentials, even for an approved action.** Semantics §6.4
  keeps refined mode and approvals away from credential requests. A push the user approves in an
  exposed session still runs with whatever credentials the user's machine already has. A
  credential bound to one approved action is typed declassification, a later Phase 4 milestone.
- **Hooks may make network calls.** Revocation runs in the hook process right after the call that
  fenced the session, outside the session's lock, within a budget of a few seconds. Revocations
  still unverified are retried on the session's later hook calls and by `sanitaire broker verify`.
  Sessions that hold no broker credentials pay nothing.
- **The broker's store is as sensitive as the guard's key seed.** Sealing protects copies of the
  store (backups, sync), not a process that can read the seed. Agents must not be able to read the
  state directory; as in ADR-0013, the sandbox is that boundary, and the guard denies the access it
  can see.
- **Backends with no revocation are labeled, not hidden.** A development secret held by a fenced
  session shows as "rotate it" in every report and keeps the session's revocations from counting
  as complete.
