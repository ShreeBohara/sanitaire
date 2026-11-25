---
title: "ADR-0020: Make agentgateway and ContextForge enforcement points of one decision contract"
description: agentgateway and ContextForge ask the Sanitaire gateway before every MCP call and report what came back, through its AuthZEN decision API and flows route only. The decision API gains what an enforcement point needs to be exact (enforced writes, answers recorded with the decision, MCP method names, server reads, pinned definitions) and per-client subject scopes. An ExtMcp processor serves agentgateway; a native plugin serves ContextForge.
---

**Status:** accepted · 2026-11-25

## Context
- **Agents reach their tools through other gateways too.** ADR-0007 says to integrate with them
  rather than rebuild them. ADR-0018 gave the Sanitaire gateway an AuthZEN 1.0 decision point and a
  route for reporting what reached a caller (`/sanitaire/v1/flows`), so that other gateways could
  ask the same gate over the same contact graph. Nothing asked it yet.
- **agentgateway v1.7.0 has the hook.** Its remote guardrail processors are gRPC services that
  speak its ExtMcp protocol over cleartext HTTP/2.
  - A processor sees each MCP call before it is forwarded (the method, the target, the raw
    `params`), and each result before it is returned.
  - It can pass, rewrite or deny either. Its `metadata` CEL expressions carry the caller's
    identity, such as `jwt.sub`.
  - It fails closed by default. A `tools/call` it denies comes back as a tool result with
    `isError`, carrying the processor's words.
  - JSON-RPC errors skip the response check.
  - agentgateway's own `mcpAuthorization` cannot see a call's arguments. Its `extAuthz` can call an
    AuthZEN endpoint, but only before the call, so nothing would report the answer.
- **ContextForge 1.1 has plugins** (its framework, cpex 0.1.4).
  - Pre and post hooks for tool calls, resource reads and prompt fetches can block. A refusal
    reaches an MCP client as a tool result with `isError`, carrying the plugin's words.
  - A tool's post hook sees its result, and upstream errors ContextForge turns into results. It
    cannot block what a timeout returns.
  - A hook learns the caller (the user ContextForge authenticated). A tool call also carries its
    upstream gateway (slug, name, id) and the tool's upstream name. A resource carries only its URI;
    a prompt only its name, prefixed with its gateway's slug.
  - `fail_on_plugin_error` is off by default, so a plugin that raises lets the call through.
- **The answer can reach the model by a path a hook does not see.** That includes an error, a
  notification, or a call that fails after it was allowed. Labelling must not depend on the
  enforcement point seeing every answer.
- **An enforcement point names the subject itself.** AuthZEN trusts it to. Until now any configured
  client could speak for any agent: ask on its behalf (an enforced refusal of an exposed agent
  infects it, T2), or report a flow that exposes it.
- **Two answers needed the relay's exactness.**
  - The relay records what a call writes into a stateful server as it relays the call; a
    decision through AuthZEN did not.
  - The flows route labelled a server's resource or prompt untrusted, because it knew only tools.

## Decision
- **One contract for every enforcement point.** Before an action, an enforced AuthZEN evaluation;
  after it, a report to the flows route. The Sanitaire gateway has no route of its own for any
  particular gateway. Each integration is a thin translator on the enforcement point's side.
- **The decision API does what the relay does.**
  - An enforced, allowed call to a tool that writes a stateful server's state records the write.
  - With `context.sanitaire.record_result`, an enforced, allowed call also records its answer
    as reaching the subject, in the same step as the decision. An enforcement point that cannot
    see every answer then has every answer recorded before any of it can arrive. The report
    after the call records it again, so a read of a stateful server's data follows the writes
    before it.
  - MCP's method names are actions: `resources/read`, `prompts/get` and `completion/complete` on
    the server's node, as the COAZ-MCP draft maps them.
  - The flows route labels a server's own node (`mcp://<server>`) by the server's profile, and
    reads it from the server's state when the server keeps any.
  - A tool whose pinned definition changed is refused here as on the relay.
- **An enforcement point speaks only for the agents it fronts.** `[authzen.subjects]` lists, per
  client, the subjects it may ask about and report flows for: exact node ids, or prefixes ending in
  `*`. A batch that strays is refused whole, before anything in it is decided. A client without an
  entry keeps the old behaviour, for single-route deployments.
- **agentgateway: `sanitaire agentgateway`**, an ExtMcp processor run beside agentgateway.
  - **Requests.** `CheckRequest` becomes an enforced evaluation with `record_result`:
    - a `tools/call` is a decision on the tool, with its arguments;
    - `resources/read`, `prompts/get`, `completion/complete` and methods the protocol does not
      define are decisions on the server, labelled as the relay labels them;
    - listings and other plumbing pass, and task requests pass with their answers recorded.
  - **Responses.** `CheckResponse` reports the result. agentgateway names the tool in the
    `tool` metadata; without it, the server's node stands in, which is never less tainted.
  - **Refusals and failures.** A refusal is `PERMISSION_DENIED` with the gate's explanation, so
    the agent reads why and can carry on with safe work. A check that fails refuses.
  - **Identity.** The adapter authenticates to the Sanitaire gateway as its own SPIFFE identity
    (a JWT-SVID it rereads whenever its file changes, or an X.509-SVID). It names callers from the
    `caller` metadata through a template.
  - **Implementation.** It implements unary gRPC on hyper's HTTP/2, with prost for the messages.
    Both were already in the dependency tree, so the processor adds no gRPC framework.
- **ContextForge: `sanitaire-contextforge`**, a native cpex plugin.
  - Its pre hooks are enforced evaluations with `record_result`, and its post hooks are reports.
  - It catches every failure and returns a violation, so it refuses whatever
    `fail_on_plugin_error` says.
  - It names callers from ContextForge's authenticated user through a template.
  - It attributes an answer to a server only by what neither the server nor the client chooses:
    a tool's gateway id and upstream name, from ContextForge's own records, looked up exactly.
    Slugs, display names, names prefixed with a slug and resource URIs are chosen by users,
    upstream servers or clients, so a server could pass for a trusted one by them.
  - Resources and prompts, whose hooks carry nothing else, and tools of unlisted gateways go to
    `contextforge-unmapped`, which the Sanitaire gateway treats as any server it does not know.
- **Servers keep one profile.** A server another gateway relays is configured in the Sanitaire
  gateway without a `url`: its labels and sink profiles come from there, whichever route a call
  takes. A server it does not know is untrusted and its tools are high sensitivity.

## Consequences
- **Exposure crosses gateways.** An agent that reads an untrusted page through agentgateway is
  refused high-sensitivity calls through ContextForge, the relay and the broker alike. Each call
  costs the enforcement point two round trips to the Sanitaire gateway: the decision, and the
  report.
- **Over-tainting on failure.** `record_result` exposes a caller whose allowed call to an untrusted
  server then fails. That is the price of covering answers the enforcement point never sees.
- **The adapter is trusted by position.** It listens on loopback only, and speaks for whoever
  reaches it. Scopes bound what it may assert, as they bound any enforcement point.
- **Through ContextForge, resources and prompts are untrusted.** Their hooks do not say which
  gateway they come from, so reading one exposes the caller, and an exposed caller is refused them,
  until ContextForge passes the gateway to those hooks.
- **What the relay does that these do not:**
  - Tool listings are not filtered by caller, so refusals come at call time.
  - Only arguments are labelled, so refined mode's check of a call's other fields is the relay's
    alone.
  - Definitions are pinned only from listings the relay sees.
  - Per-caller credentials are issued only for servers the Sanitaire gateway relays.
  - Delegation tokens are not passed through the plugins.
- **Checked against a real Sanitaire gateway, not yet against real agentgateway or ContextForge.**
  The adapter is tested with a client that sends ExtMcp exactly as agentgateway's v1.7.0 proto
  defines it. The plugin is tested against cpex's classes, or a stand-in that mirrors them where
  cpex is not installed. Neither has run inside the real gateway yet: that needs their release
  binaries and packages.
