---
title: Gateway plugins
description: agentgateway and IBM ContextForge as enforcement points of a Sanitaire gateway. Every MCP call they relay is a decision in the same contact graph, every answer is recorded before the caller sees it, and every failure refuses.
---

Agents that reach their tools through agentgateway or ContextForge can be held by the same gate as
agents that use [sanitaire gateway](/docs/gateway) directly. An agent that reads an untrusted page
through one gateway is refused high-sensitivity calls through all of them, and its credentials from
the broker are revoked.

Both integrations speak one contract with the Sanitaire gateway (ADR-0020):
1. **Before each call:** an [AuthZEN evaluation](/docs/gateway#the-authzen-api) that is the call
   itself (`sanitaire.enforce`).
   - The gate decides it and records the decision.
   - It records what the call writes into a stateful server.
   - With `sanitaire.record_result`, it also records what the call will return as reaching the
     caller. That covers answers the gateway's hooks never see, such as upstream errors and
     notifications.
2. **After it:** a report of what came back (`/sanitaire/v1/flows`), before the caller sees it. A
   read of a stateful server's data is thus recorded after the writes that came before it.
3. **On any failure,** the call is refused, or the result withheld.

## The Sanitaire side

The servers another gateway relays are configured without a `url`: the Sanitaire gateway only
profiles them. List each gateway's SPIFFE ID as an enforcement point, and hold it to the callers it
fronts:

```toml
[authzen]
clients = ["spiffe://example.org/agentgateway", "spiffe://example.org/contextforge"]

[authzen.subjects]
"spiffe://example.org/agentgateway" = ["spiffe://example.org/agent/*"]
"spiffe://example.org/contextforge" = ["agent://contextforge/*"]

[servers.web]               # relayed elsewhere, so no url
integrity = "untrusted"
sensitivity = "low"

[servers.notes]
integrity = "trusted"
stateful = true
[servers.notes.tools.read_note]
effect = "read"
```

A server the Sanitaire gateway does not know is untrusted, and its tools are high sensitivity.

## agentgateway

agentgateway (v1.3.0 and later) sends MCP calls through remote guardrail processors: gRPC services
that speak its ExtMcp protocol. `sanitaire agentgateway` is one, run beside agentgateway:

```toml
# ~/.sanitaire/agentgateway.toml
listen = "127.0.0.1:9001"

[sanitaire]
url = "https://sanitaire.example.org"
token_file = "/run/spire/agentgateway.jwt"   # its JWT-SVID; or cert and key for mutual TLS

[callers]
subject = "{id}"                # callers are SPIFFE IDs here

[servers]
public-web = "web"              # agentgateway's target name -> the Sanitaire gateway's server
```

```bash
sanitaire agentgateway run
```

In agentgateway's configuration, route MCP calls through it:

```yaml
mcpGuardrails:
  processors:
  - kind: remote
    host: "127.0.0.1:9001"
    failureMode: failClosed
    metadata:
      caller: "jwt.sub"                                # or source.spiffeId, for mutual TLS
      tool: 'has(mcp.tool) ? mcp.tool.name : ""'
    methods:
      "tools/call": full
      "resources/read": full
      "prompts/get": full
      "completion/complete": full
```

- **Callers.** `caller` names the caller, as agentgateway authenticated it. The adapter refuses a
  call without one. `[callers] subject` turns it into a node: `{id}` alone when callers are SPIFFE
  IDs, a template such as `agent://agentgateway/{id}` otherwise.
- **Tools.** `tool` lets the adapter label a result by the tool that returned it: a stateful
  server's reading tool returns its state. Without it, the server stands in, which is never less
  tainted.
- **What is decided.** A `tools/call` is a decision on the tool. `resources/read`, `prompts/get`,
  `completion/complete` and methods the protocol does not define are decisions on the server, as
  the relay makes them. Listings and other plumbing pass.
- **What a refused agent sees.** A refused tool call comes back as a tool result with `isError`,
  carrying the gate's explanation, so the agent can carry on with safe work. Other methods get a
  JSON-RPC error (-32001).
- **Failures.** A check the adapter cannot answer refuses, and agentgateway's processors fail
  closed by default. The adapter waits five seconds for the Sanitaire gateway (`timeout_ms`), under
  agentgateway's own ten.
- **Who may reach it.** It listens on loopback only and speaks for whoever reaches it, within its
  subject scope. Run it in agentgateway's network namespace (its pod, or its host).
- **Ordering.** List it after any processor that rewrites a call, so the call it decided is the call
  that is made.

## ContextForge

`sanitaire-contextforge` is a native plugin for ContextForge 1.1 (its framework, cpex 0.1.4).
`python/contextforge/README.md` covers it in full:

```yaml
# ContextForge's plugins/config.yaml
plugins:
  - name: "Sanitaire"
    kind: "sanitaire_contextforge.SanitairePlugin"
    hooks: ["tool_pre_invoke", "tool_post_invoke", "resource_pre_fetch",
            "resource_post_fetch", "prompt_pre_fetch", "prompt_post_fetch"]
    mode: "sequential"
    on_error: "fail"
    priority: 10
    config:
      url: "https://sanitaire.example.org"
      token_file: "/run/spire/contextforge.jwt"
      subject: "agent://contextforge/{id}"
      gateways: { "4f2a9c0e8b7d4e1f9a3b5c6d7e8f9012": "notes" }   # by gateway id
```

- **Callers.** A caller is the user ContextForge authenticated, by email. Give every agent an
  identity of its own: agents that share one share exposure.
- **Servers.** A server's label decides whether reading it exposes a caller, so the plugin
  attributes an answer to a server only by what neither the server nor the client chooses. A tool
  call carries its gateway's id and the tool's upstream name from ContextForge's own records, and
  `gateways` maps gateway ids to the Sanitaire gateway's servers. Slugs and display names are not
  used: users choose them, and they are not unique.
- **Resources and prompts** reach their hooks with only a URI or a name, which upstream servers
  and clients choose, so they are always from `contextforge-unmapped`. So is a tool of an unlisted
  gateway. The Sanitaire gateway treats it as any server it does not know (untrusted, high
  sensitivity), so reading a resource or prompt through ContextForge exposes the caller.
- **What a refused agent sees.** An MCP client gets a tool result with `isError`, saying which
  plugin blocked the call and why.
- **Failures.** Every error is a refusal, whatever ContextForge's `fail_on_plugin_error` says.

## What they do not do yet

- **Tool listings are not filtered** by what the caller may call, as the relay's are, so refusals
  come at call time.
- **Only arguments are labelled.** Refined mode's check of a call's other fields is the relay's
  alone.
- **Definitions are pinned only from listings the relay sees.** A tool whose pinned definition
  changed is refused through every gateway, but a server reached only through another gateway is
  not pinned.
- **Resources and prompts through ContextForge are untrusted.** ContextForge does not tell their
  hooks which gateway they come from, so the plugin cannot give them their server's label.
- **Per-caller credentials** are issued only for servers the Sanitaire gateway relays.
- **Delegation tokens** are not passed through, so callers behind these gateways get
  [typed arguments](/docs/gateway#typed-arguments) (the Sanitaire gateway types the arguments they
  send), but not the values a principal binds in a delegation.
- **ContextForge is not yet checked live.** The agentgateway processor has run inside a real
  agentgateway (below). The ContextForge plugin is tested against cpex's classes, with a stand-in
  that mirrors them where cpex is not installed, but has not yet run inside a real ContextForge.

## Testing it

```bash
cargo test -p sanitaire-agentgateway
just test-contextforge
```

`eval/plugins/agentgateway_live.py`
runs the processor inside a real agentgateway, configured as above, with JWT authentication, in
front of an untrusted web server and a trusted mail server. It passed against agentgateway 1.7.0
on 2026-11-29:
- agentgateway accepted the configuration;
- a clean caller's email was sent;
- reading the untrusted page was allowed;
- the exposed caller's next email came back as a tool error carrying Sanitaire's explanation, and
  so did every later one;
- the Sanitaire gateway reported the caller infected;
- a call without a valid token never reached a tool.

```bash
AGENTGATEWAY_BIN=/path/to/agentgateway just live-agentgateway
```
