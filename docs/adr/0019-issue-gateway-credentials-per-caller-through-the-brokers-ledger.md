---
title: "ADR-0019: Issue gateway credentials per caller through the broker's ledger"
description: The broker issues and revokes through a ledger interface that guard sessions and the gateway both implement, so each gateway caller gets its own short-lived credential for a server, presented upstream on its requests only and revoked with probes when the caller is fenced; the gateway also serves RFC 8693 token exchange over HTTP.
---

**Status:** accepted · 2026-11-25

## Context
- **One credential for every caller is the gateway's weakest point.** ADR-0018 left each server with
  one credential, the gateway's own. The server cannot tell callers apart, and nothing records which
  caller used it. When one caller is fenced, the gate refuses its high-sensitivity calls, but the
  credential stays live: revoking it would cut off every caller.
- **The broker only worked through guard sessions.** It already issues short-lived credentials only
  to clean agents, records each grant in the holder's kernel, and proves every revocation with
  probes (ADR-0015). Every operation it needed from the holder's kernel went straight to the
  guard's session store:
  - deciding an issue (`begin_issue`);
  - queueing revocations, and taking them off the queue;
  - recording probes;
  - sealing the log for a receipt.
- **The exchange was CLI-only.** RFC 8693 token exchange existed only as `sanitaire broker exchange`,
  for guard sessions (ADR-0017).
- **Minting can be slow.** A GitHub installation token takes a network round trip, and a probe
  takes another. The gateway's kernel sits behind one lock for every caller, so holding it from the
  gate's answer until the grant is recorded, as a guard session does, would stall every other
  caller for that long.
- **MCP forbids token passthrough.** The gateway must present credentials issued for the server,
  never one a caller supplies.

## Decision
- **The broker issues and revokes through a ledger.** The `Ledger` interface covers what the
  broker needs from wherever the holder's kernel lives:
  - ask the gate about an issue, recording nothing;
  - record the grant once the credential exists;
  - request revocations, and read and clear the queue;
  - record probes;
  - seal the log for a receipt.

  A guard session is one implementation, and behaves exactly as before. The gateway's contact graph
  is another. The broker files grants under the ledger's id, `gateway:<name>` for a gateway. Only
  the running gateway changes its ledger, so the CLI's `broker revoke` and `broker verify` refuse or
  skip gateway grants.
- **A server's credential can be each caller's own.** With `broker = "<name>"` in a server's
  `credential`:
  - The broker issues the caller a credential the first time it calls that server. The holder is
    the caller's SPIFFE ID.
  - The gateway presents it upstream on all of that caller's requests to that server, session
    streams and endings included, and on no one else's. The caller never sees it.
  - It is reused until a quarter of its life before it expires, at most a minute before. It is never
    presented once its revocation is requested.
  - Each caller and server pair issues one at a time, so a slow backend delays no one else.
- **The gateway does not hold its gate while a credential is minted.** Recording asks the gate
  again, and refuses if the answer has changed, for instance because the caller became exposed in
  between. The broker then revokes what it minted. The second check records no decision, so a
  refusal there does not count as the caller's attempt (T2): the caller asked while it was clean.
- **The fence revokes through the gateway's ledger.** When a caller becomes exposed, the kernel
  requests the revocation of its high-sensitivity credentials.
  - The ledger queues those requests in the same step that writes them to the log. If it cannot
    write the queue, it refuses everything until restarted, as it does when it cannot write the log.
  - A worker woken by the queue has the broker revoke each credential and probe it until a probe
    sees it dead. Every probe is recorded in the gateway's log.
  - The broker then writes a receipt. It verifies against the same checkpoint key as the guard's,
    since both derive from the state directory's seed.
  - On start, any revocation the log requests but the queue lost is queued again, unless the broker
    already settled it.
- **An exposed caller gets no new credential.** It therefore loses every server whose credential is
  high sensitivity, low-sensitivity tools included. A low-sensitivity credential survives exposure,
  as the fence leaves it alone.
- **`/oauth2/token` serves RFC 8693** for the credentials listed under `[broker] exchange`.
  - The caller proves a SPIFFE identity, as on every route.
  - The delegation token's current actor must be the caller. The token is accepted as the caller's
    delegation, as the `Sanitaire-Delegation` header's would be, and must cover the credential.
  - The gate must let the caller obtain it.
  - Unlike a relayed credential, an exchanged one is handed to the caller. The fence revokes it in
    the same way.

## Consequences
- **Revocation without collateral.** A fenced caller's credentials are revoked, proven dead and
  receipted without touching anyone else's. The backend's own records say which caller each
  credential was issued to: OpenBao keeps the grant in the token's metadata, and the `act` chain
  when the caller has a delegation.
- **A round trip on first use.** A caller's first call to a server, and the first after renewal,
  waits for the backend.
- **Exposure costs a server whole.** A caller that becomes exposed loses servers whose credential is
  high sensitivity entirely. Operators choose each credential's sensitivity in `broker.toml`, and
  can release the caller once it has been reviewed.
- **Restarts re-issue.** Issued credentials are held in memory, so a restart issues callers new
  ones. The old ones are left to expire at their configured time to live (by default fifteen
  minutes for OpenBao, an hour for a GitHub App), because no revocation was requested for them.
- **Exchanged credentials leave the gateway.** The workload that exchanged one must keep it from its
  model; the gateway cannot.
- **Static secrets cannot be revoked.** Only revocable backends (OpenBao, GitHub Apps) should
  back per-caller credentials. A static secret from the `env` backend is reported as one to rotate.
