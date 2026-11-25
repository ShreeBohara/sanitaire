---
title: "ADR-0018: Gate MCP over HTTP for SPIFFE callers in one contact graph"
description: The gateway relays Streamable HTTP MCP servers to callers that prove a SPIFFE identity, gates every call in one kernel shared by all callers so exposure crosses between agents through stateful servers, binds every server-issued handle to its caller, and serves the same decisions through the AuthZEN Authorization API.
---

**Status:** accepted · 2026-11-20

## Context
The guard and the MCP launcher protect one Claude Code session on one machine. Agents that run
elsewhere, in other frameworks, reach their tools over HTTP, and a gateway is where all of their
calls meet. Several gateways already exist (agentgateway, IBM ContextForge, Docker's), so
ADR-0007 says to plug into them. The plugins need a standard question to ask, and agents that use
no gateway need one of ours. Several facts shaped it:
- **MCP 2026-07-28 is stateless.** The `initialize` handshake and `Mcp-Session-Id` are gone, every
  request carries its version and the client's capabilities in `_meta`, and routing headers
  (`Mcp-Method`, `Mcp-Name`) must match the body. A server asks for input by answering
  `input_required` with an opaque `requestState` the client sends back (MRTR), and tasks are an
  extension polled by id. Without sessions, exposure has to be keyed to who is calling.
- **Claude Code 2.1.283 still speaks 2025-11-25:** sessions, and server-initiated requests on SSE
  streams. A gateway that serves real agents today has to serve both eras.
- **Self-reported identity is worthless for taint.** An agent that can name itself anew leaves its
  exposure behind. SPIFFE gives workloads attested identities: X.509-SVIDs for mutual TLS and
  JWT-SVIDs for bearer tokens, each verified against its own trust domain's bundle.
- **Every handle a server issues is a capability.** With one upstream credential for all callers,
  the server cannot tell callers apart. A session id, a task id or a `requestState` presented by
  the wrong caller would resume someone else's work. The spec's best practices say to bind handles
  to the authenticated principal.
- **ContextForge let a client header override the upstream credential**, and MCP forbids token
  passthrough: a server must not accept tokens that were not issued for it.
- **AuthZEN Authorization API 1.0 is final** (January 2026): a standard request a policy
  enforcement point sends to a decision point. A COAZ-MCP binding is a working-group draft.

## Decision
- **Callers prove a SPIFFE identity.** The gateway accepts an X.509-SVID over mutual TLS, verified
  during the handshake against the authorities of the trust domain its URI names and no other, or
  a JWT-SVID bearer token whose audience is the gateway. A client that presents both must name the
  same identity in each. The identity is the caller's node in the contact graph. Plain HTTP is
  allowed only on loopback.
- **One kernel for every caller.** Callers, tools and servers share one contact graph, persisted
  as one evidence log, so exposure spreads between agents the way data does. A stateful server's
  stored data is a `memory` node that its writing tools write and its reading tools read. An agent
  that writes after reading something untrusted exposes the next agent that reads, and an agent
  that read before the write is not exposed (time-respecting paths, §5.2).
- **Every call is a gate decision.** `tools/call` is `call_tool` on `tool://mcp/<server>/<tool>`.
  `resources/read`, `prompts/get`, `completion/complete` and unknown methods are `call_tool` on the
  server's node. Everything a call sends is labelled by the caller's state, not only its
  arguments: input responses and any other field the client set too, and `_meta` as client
  metadata. Values are untrusted once the caller is exposed, as confidential as the most
  confidential data it has received, and secret if they hold a credential. Refined mode covers only
  a tool's arguments, so an exposed caller's call that carries anything else is refused. Clients
  may send only the protocol's own notifications.
  Refusals of tool calls come back as tool errors (`isError`), so the model can carry on with safe
  work. Escalations need a person, and the gateway has no one to ask, so they are refused.
- **What a server returns is a flow, recorded before it is relayed.** Results, errors, task results
  and sampling requests reach the caller's model, labelled with the integrity and confidentiality
  the configuration gives their server: untrusted unless the operator vouches for everything the
  server can return. If the flow cannot be recorded, the result is withheld. Notifications that
  carry words (log and progress messages, task notifications) are flows too. An elicitation is
  addressed to the person and a roots request carries nothing from the server, so neither exposes
  the caller; otherwise an untrusted server's confirmation dialog would block every action that
  asks for one.
- **Definitions are pinned.** Tool definitions and a server's instructions reach the client's model,
  so the first ones seen are pinned, vouched for by whoever added the server. A tool whose
  definition later changes is withheld and refused, and changed instructions are not relayed, until
  an operator resets the server's pins. A server whose authors are not vouched for is configured
  `definitions = "untrusted"`, and its listings are flows into the caller. The gateway attaches
  its label under `_meta["sanitaire/label"]`, and strips any `sanitaire/` key a server set.
- **`tools/list` shows only what the caller could be allowed to call** (§6.3), and a modern
  result's cache scope becomes private.
- **Both eras are relayed, not translated.** Every routing header a request carries must match its
  body and appear once, in either era: a modern request must carry `MCP-Protocol-Version`,
  `Mcp-Method` and `Mcp-Name`, and an `Mcp-Param-*` header must be one the tool declares
  (`x-mcp-header`, learned from relayed listings) and carry the argument's value. The gateway
  relays exactly the values it checked. A legacy session is
  bound to the caller whose `initialize` opened it; a session id from anyone else gets 404. The
  server's own requests on a legacy stream are relayed only if the configuration lets that server
  ask for that kind of input (elicitation by default; sampling and roots by choice). Otherwise the
  gateway refuses them on the client's behalf, and accepts a client's answer only to a request it
  relayed to that caller.
- **Server handles are bound to their caller.** A `requestState` is wrapped in an envelope
  HMAC-SHA256-signed with a key derived from the gateway's seed. The envelope binds the caller,
  the server, the method, a JCS digest of the request's parameters and an expiry of ten minutes.
  Only that caller, retrying that request, gets the server's state back. A task id is bound to the
  caller whose call created it, and `tasks/list` is not relayed.
- **The gateway presents its own credential.** Each server's credential comes from the gateway's
  environment or a file. The caller's `Authorization`, cookies and session headers never reach a
  server; only the protocol's own headers are relayed.
- **Delegation tokens bound what a caller may do.** A caller presents one in a
  `Sanitaire-Delegation` header. It is accepted only if its current actor is the authenticated
  caller and its signers are trusted for its trust domains (ADR-0017), and the bound stays when the
  header is left off. `require_delegation` refuses callers until they present one.
- **The same decisions over AuthZEN.** `/access/v1/evaluation` and `/access/v1/evaluations` map an
  evaluation onto a gate request against the same kernel, for the enforcement points the
  configuration lists. An evaluation records nothing unless its context says
  `sanitaire.enforce`; then it is the attempt itself, and T2 applies. AuthZEN cannot say that data
  reached a subject, so `/sanitaire/v1/flows` lets an enforcement point report a tool's result or
  a caller's arguments.
- **Operators are identities too.** Status and release are routes for the SPIFFE IDs in
  `[admin]`. A development trust domain (`sanitaire gateway token`) lets a person try the gateway
  without SPIRE; agents are denied that command, because minting oneself a fresh identity is how
  an agent would leave its exposure behind.

## Consequences
- **Framework-neutral containment.** Any MCP client that can send a header gets per-call gating
  keyed to an attested identity, and contact tracing across agents that share servers.
- **Plugins have a standard question to ask.** agentgateway and ContextForge can call the AuthZEN
  API and the flows route; the plugins themselves are the next step.
- **Labels are only as good as the configuration.** A server marked trusted, or a tool whose effect
  is understated, under-taints. Untrusted is the default, and read-write is the default effect of
  a stateful server's tools.
- **One upstream credential per server for now.** Credentials are not yet issued per caller
  through the broker, and the RFC 8693 exchange is not yet served over HTTP. Both need the broker to
  work against the gateway's kernel, not only guard sessions. (Superseded by ADR-0019.)
- **Pinning trusts first sight.** A server that is malicious from its first listing is caught only
  if it is configured `definitions = "untrusted"`; a later rewrite is caught either way. Prompt and
  resource listings are not pinned.
- **Restarting forgets handles.** Sessions, tasks and request states are bound in memory, so after a
  restart clients start again; the contact graph and every decision survive in the log.
- **One process.** The gateway holds its state directory for as long as it runs; a second gateway
  needs its own name and its own graph until the control plane joins them (Phase 7).
