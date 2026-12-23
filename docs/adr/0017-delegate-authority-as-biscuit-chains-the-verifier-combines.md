---
title: "ADR-0017: Delegate authority as Biscuit chains the verifier combines"
description: Every delegation edge carries a Biscuit token whose hops kernels co-sign with the delegator's compartment; the verifier, not Datalog, combines the blocks so authority only narrows and exposure cannot be stripped; the chain reads as an RFC 8693 act claim, bound to SPIFFE trust domains, and buys credentials through token exchange.
---

**Status:** accepted · 2026-11-20. Amended by ADR-0027: what a token may hold.

## Context
The guard records a `delegates` edge when a conversation starts a subagent, and exposure travels
along it. Nothing records what authority was handed over, by whom, or what the delegator had read
when it handed it on. Inside one kernel the graph answers those questions. Across processes it
cannot: an agent on another machine that receives a task needs to know on whose behalf it acts, how
far its authority goes, and whether anyone upstream had read untrusted content. It needs to know
without trusting the process that sent the task.

Three standards cover parts of this:
- **RFC 8693's `act` claim** nests actors, the current one outermost. RFC 8693 says prior actors are
  informational only for access control. That is right for authority, but agents need the history
  for exposure: an exposed delegator taints whatever it hands on.
- **Biscuit tokens** support offline attenuation: anyone holding a token appends a block whose
  Datalog checks narrow it. We found two problems with running a holder's Datalog. Rules a holder
  appends run in the authorizer, so a holder can burn the verification budget on every call; the
  facts-only check added for that (78c7072) read blocks back through Biscuit's printer. Biscuit
  prints names and strings without escaping them, so a rule named `ok(1); //` printed as a fact and
  a comment, and passed. That is fixed in 41aa3e7: kernel tokens carry facts only, read from their
  protobuf encoding.
- **SPIFFE IDs** are the node identifiers the semantics recommends (§2.1). A hop co-signed by a
  kernel should count for an agent in a trust domain only if that kernel speaks for that domain.

## Decision
- **A delegation token is a Biscuit whose hops kernels co-sign.** The authority block, signed with
  the minting kernel's token key, names the principal, the first actor, what it may do (grants),
  when the delegation was issued and expires, and how many times it may be handed on. Each later
  block is a third-party block signed by the kernel that saw a hop. It names the delegator and the
  new actor, the delegator's compartment as that kernel knew it, and optionally narrower grants, an
  earlier expiry or a lower depth limit. A block a holder appends without a kernel's signature makes
  the token invalid. So does a hop whose delegator is not the previous actor, or one that does not
  follow the previous block in causal time.
- **Facts only; the verifier combines them.** Grants are an action (`call_tool`,
  `request_credential`, `mint_credential` or `*`) and a resource: an exact identifier, or a prefix
  followed by `*`. The verifier intersects grants across blocks, takes the earliest expiry, applies
  every depth limit, and accumulates exposure. Any predicate outside the vocabulary, any rule or
  check, and any term that is not a string or an integer makes the token invalid. Blocks are read
  from the protobuf, never from printed Datalog. No block can widen what the token allows, a
  kernel's included, and nothing in a token runs.
- **Exposure is co-signed.** The kernel writes the delegator's compartment from its own graph, so the
  delegator cannot leave it out. A hop from an exposed, infected or quarantined delegator marks the
  chain exposed. A kernel that accepts the token records the `delegates` edge into the actor with an
  untrusted label, so the actor is exposed there too (T1).
- **The gate enforces delegated authority.** Cedar gets a new fact, `in_scope`: the action falls
  within the subject's latest delegation, which has not expired and none of whose blocks is revoked.
  A new baseline forbid, `outside-delegation`, denies everything else and is never escalated:
  approving one action must not widen what a principal delegated. A subject never delegated to is
  unrestricted, so integrations that do not delegate behave as before.
- **Revocation is by block.** Each block's revocation identifier (its signature) revokes every token
  that contains it, so revoking a hop ends the authority of everyone downstream of it. Quarantining
  a node (T3) revokes the block that delegated to it, so whatever it handed on ends with it (§8.4).
  Kernels do not share revocation lists yet: across kernels, a revocation is bounded by the
  token's expiry, at most seven days, until the control plane distributes them (Phase 6).
- **SPIFFE identities bind keys.** A node identifier with the `spiffe` scheme must be a valid SPIFFE
  ID. The kernel's `trust_domains` setting lists the kernel keys that may mint, or co-sign hops, for
  each trust domain. A hop from a delegator in a listed domain counts only if one of those keys
  signed it. Other hops need a trusted kernel's key.
- **The chain is an RFC 8693 `act` claim.** Verified facts carry the chain as nested actor claims, the
  current actor outermost. The broker records the holder's chain and principal on every grant, and
  in OpenBao's token metadata (`sanitaire_act`, `sanitaire_principal`), so OpenBao's own lookups and
  audit records say who acted for whom. `Broker::exchange` (`sanitaire broker exchange`) implements
  RFC 8693's token exchange grant. A delegation token is the subject token
  (`urn:sanitaire:params:oauth:token-type:delegation`), its current actor holds the credential, and
  both the token's grants and the holder's gate must allow it. Actor tokens are refused, because the
  actor is the one a kernel co-signed. Scopes are refused, because a credential's scope is
  configured with it.
- **Tokens are reproducible.** The key pair that signs each block's successor is derived from the
  kernel's seed, its episode, the next log position and the request. Ed25519 signatures are
  deterministic, so a conformance vector pins tokens byte for byte, and steps take the tokens
  earlier steps minted (`bind`).
- **The guard delegates per session.** When a session opens, the main conversation gets your
  delegation: all authority, for seven days, renewed within an hour of expiry, depth two. Each
  subagent gets a hop from its parent. `/clear` and an operator's release pass through quarantine,
  which revokes the old delegations; every agent then gets a fresh one. A hop the kernel refuses
  degrades the session, so sinks are denied rather than a subagent left unrestricted.

## Consequences
- **Authority only narrows, and exposure only accumulates,** along any chain, in any kernel that
  trusts the signers. Property tests check both against random chains.
- **Holders cannot attenuate offline.** That is the Biscuit feature we give up. In Sanitaire the
  holders are agents, and agents never hold the authority that delegation hands on.
- **Tokens grow by about 700 bytes a hop** in base64, and a token has at most 64 blocks.
- **Revocation across kernels waits for the control plane;** until then expiry bounds it.
- **The guard delegates all authority.** It gates sinks, not every tool call, so there is nothing
  narrower to hand a subagent yet. Narrowing is for integrations whose agents have different jobs,
  through the kernel API and the gateway.
- **The exchange maps refusals to RFC 8693's `invalid_request` and backend failures to
  `server_error`** by the broker's error messages, which is good enough for one caller and the CLI.
  The gateway (Phase 4) will need structured errors.
- **SVIDs are not checked yet.** A trust domain binds kernel keys, but no caller proves a SPIFFE
  identity with an X.509 or JWT SVID; that arrives with the gateway, where remote callers do.
