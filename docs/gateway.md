---
title: sanitaire gateway
description: An MCP gateway and AuthZEN decision point. Callers prove a SPIFFE identity, every call is a gate decision in one contact graph shared by all agents, and server handles are bound to the caller they were issued to.
---

The guard and the MCP launcher protect one Claude Code session on one machine. The gateway
protects agents wherever they run, in any framework, by sitting where their tool calls meet:

- **It relays MCP servers over Streamable HTTP**, each configured server at `/mcp/<name>`, in both
  protocol eras: 2026-07-28 (stateless, `input_required`, the tasks extension) and 2025-11-25
  (sessions and server-sent requests, which Claude Code still speaks).
- **Callers prove who they are with SPIFFE**: an X.509-SVID over mutual TLS, or a JWT-SVID bearer
  token. Exposure is keyed to that identity, not to a connection or a session.
- **Every call is a gate decision** in one contact graph shared by every agent, so exposure spreads
  from one agent to another through a server they both use, exactly as far as the data did.
- **What a server returns is labelled** and recorded before it reaches the caller. An untrusted
  server's answer exposes the agent that reads it, and that agent loses high-sensitivity tools,
  which disappear from its tool list and come back as tool errors when called.
- **Other gateways can ask the same questions** through the OpenID AuthZEN Authorization API.

See [ADR-0018](/docs/adr/0018-gate-mcp-over-http-for-spiffe-callers-in-one-contact-graph) for why it
works this way.

## Try it

A gateway in front of one MCP server, for an agent on the same machine:

```toml
# ~/.sanitaire/gateway.toml
[gateway]
id = "spiffe://dev.local/sanitaire/gateway"
listen = "127.0.0.1:8443"            # without [gateway.tls], loopback only

[trust_domains."dev.local"]
jwt_bundle = "/home/you/.sanitaire/gateway/dev/dev.local/bundle.json"  # the path `token` prints

[servers.notes]
url = "http://127.0.0.1:9000/mcp"
integrity = "untrusted"             # how its results are labelled
stateful = true                     # one caller can read what another wrote
sensitivity = "low"                 # its tools, unless listed below
[servers.notes.tools.delete_all]
sensitivity = "high"
```

Mint the agent an identity from a development trust domain. Only a person can run this, and the
guard denies it to agents: an agent that could mint itself a new identity would leave its exposure
behind with the old one.

```bash
sanitaire gateway token --id spiffe://dev.local/agent/claude > ~/.sanitaire/claude.jwt
```

Check the configuration, then serve it:

```bash
sanitaire gateway check
```

```bash
sanitaire gateway run
```

Point the agent at the gateway, with its token. In Claude Code's `.mcp.json`:

```json
{
  "mcpServers": {
    "notes": {
      "type": "http",
      "url": "http://127.0.0.1:8443/mcp/notes",
      "headers": { "Authorization": "Bearer ${SANITAIRE_JWT}" }
    }
  }
}
```

In production, SVIDs come from SPIRE or another SPIFFE implementation that attests each workload.
Configure each trust domain's bundle (`bundle`, a SPIFFE bundle in JWKS form; or `x509_bundle` and
`jwt_bundle`), and give the gateway a TLS identity:

```toml
[gateway.tls]
cert = "/run/spire/svid.pem"
key = "/run/spire/svid.key"
require_client_cert = false          # true: X.509-SVIDs only, no bearer tokens
```

## Who is calling

- **An X.509-SVID** is checked during the TLS handshake: exactly one URI, a workload's SPIFFE ID;
  not an authority; allowed to sign, not to sign certificates; client authentication if it states
  its uses. Its chain must lead to an authority of *the trust domain its URI names*, so one trust
  domain's authority cannot vouch for an identity in another.
- **A JWT-SVID** must be signed with a key of its subject's trust domain, with an algorithm from the
  JWT-SVID set (RS, PS and ES with SHA-2; never `none` or HMAC), name the gateway in `aud`, and not
  have expired (30 seconds of clock skew allowed).
- **Both at once** must name the same identity.

The audience is the gateway's `id`, plus its `url` and any `audiences` you list. A request without
an identity gets 401 with `WWW-Authenticate: Bearer resource_metadata="…"`, pointing at the
server's RFC 9728 metadata. Browser origins are refused unless listed in `allowed_origins`, against
DNS rebinding.

## What is gated

| A caller sends | The gate decides on | A refusal is |
|---|---|---|
| `tools/call` | the tool, `tool://mcp/<server>/<tool>` | a tool error (`isError`) |
| `resources/read`, `prompts/get`, `completion/complete`, any other method | the server, `mcp://<server>` | a JSON-RPC error, code -32001 |
| `tools/list` | each tool: only those the caller could be allowed to call are listed | — |
| `tasks/get`, `tasks/update`, `tasks/cancel` | whether the caller created the task (`tasks/update` is also gated like the task's tool) | "unknown task" |
| `initialize`, `server/discover`, listings, `subscriptions/listen`, `ping` | nothing: relayed | — |

Everything a call sends the server is labelled, not only its arguments. The arguments, the input
responses of a retry, and any other field the client set are labelled by the caller's state, as the
guard labels arguments: untrusted once it is exposed, as confidential as the most confidential data
it has received, and `secret` if a value holds a credential. Fields other than the arguments are
labelled as `#<field>`, such as `#inputResponses`. The request's `_meta` is labelled `#meta`: client
metadata, so public, unless it holds a credential. A credential headed for a public sink is
refused wherever it travels in the request.

The sink rules are the kernel's (§6.2): an exposed agent is denied high-sensitivity tools unless a
tool is in refined mode and its authority-bearing arguments are trusted. Refined mode covers only a
tool's arguments, so a call from an exposed agent that carries anything else, such as an answer to
an elicitation, is refused. An escalation needs a person, and the gateway has no one to ask, so it
is a refusal.

Clients may send only the protocol's own notifications (`initialized`, `cancelled`, `progress`,
`roots/list_changed`), rebuilt from their protocol fields: a cancellation's free-text reason, a
progress message or a field of the client's own could carry data past the gate.

### Server profiles

Each server's entry says how to label what it returns and what its tools are:

| Key | Default | Meaning |
|---|---|---|
| `url` | none | Its Streamable HTTP endpoint. Without one, the gateway does not relay to it, but its labels and profiles still apply to AuthZEN questions about its tools |
| `integrity` | `untrusted` | The integrity of everything it returns. Say `trusted` only if you vouch for every result, including data it stores for other callers |
| `confidentiality` | `internal` | The most confidential data it returns |
| `stateful` | `false` | It keeps what callers send it. Its state is then the node `memory://mcp/<server>` |
| `sensitivity` | `high` | Sensitivity of tools without an entry, and of its other methods |
| `accepts` | `internal` | The most confidential data its tools may receive |
| `input` | `["elicitation"]` | Input it may ask the client for: `elicitation`, `sampling`, `roots` |
| `definitions` | `pinned` | Its tool definitions and instructions: `pinned` as first seen, or `untrusted`, in which case every listing reaches the caller as a flow from the server |
| `credential` | none | The header (`header`, `prefix`) and secret (`env` or `file`) the gateway presents upstream |
| `ca` | system roots | Authorities for its TLS certificate |
| `tools.<name>` | | `sensitivity`, `authority_args`, `refined`, `accepts`, `escalate`, and `effect` on a stateful server: `read`, `write`, `read_write` (the default) or `none` |

### Exposure that crosses agents

On a stateful server, a tool that writes records a `writes` flow from the caller into the server's
memory node, and a tool that reads records a `reads` flow out of it. The contact graph carries
exposure along time-respecting paths (§5.2). So:

1. a researcher reads a poisoned page through an untrusted fetch server, and is exposed;
2. it writes a summary to a shared notes server, which now holds untrusted data;
3. a mailer that reads the notes is exposed, though it never touched the web, and loses
   `send_email`;
4. an agent that read the notes *before* step 2 is not exposed.

## What comes back

Everything a server returns on a call that can reach the caller's model is a flow into the caller:
results, errors, task results, and sampling requests (messages the server wants the model to read).
The gateway records it first; if it cannot, it withholds the result. An elicitation is addressed to
the person using the client, and a roots request carries nothing from the server, so neither
exposes the caller. A client whose model answers elicitations itself reads the server's words, so
do not allow elicitation (`input`) from a server you would not let it read. Each result carries the
gateway's label:

```json
"_meta": { "sanitaire/label": { "integrity": "untrusted", "confidentiality": "internal", "source": "tool://mcp/web/fetch_page" } }
```

A `sanitaire/` key a server sets itself is removed, so no server can claim a label.

A server's notifications are flows too when they carry words: log messages, progress messages,
task notifications and anything the gateway does not know. List changes, resource updates (a URI)
and progress without a message carry none, and are rebuilt from their protocol fields before they
are relayed, so nothing else a server puts in them gets through unlabelled.

### Definitions

What a listing or a handshake says about a server reaches the client's model too: its tools'
descriptions and schemas, and its instructions. By default they are **pinned**: the first
definitions the gateway sees are vouched for by whoever added the server, and a server that later
changes one (a rug pull) gets the tool withheld from listings and its calls refused, and changed
instructions are not relayed. Pins are kept in the gateway's state, so they survive restarts. After
reviewing the change, an operator resets the server's pins and the next definitions seen are
pinned:

```bash
curl https://gateway.example.org/sanitaire/v1/pins/reset -H "Authorization: Bearer $OPERATOR_JWT_SVID" \
  -d '{"server": "notes"}'
```

For a server whose authors you do not vouch for, set `definitions = "untrusted"`: every listing and
its instructions then reach the caller as a flow from the server, labelled with its integrity.

### Handles a server issues

The gateway presents one credential to each server for all callers, so the server cannot tell
callers apart. Every handle it issues is therefore bound to its caller by the gateway:

- **`requestState`** (2026-07-28, `input_required`): wrapped in an envelope signed with HMAC-SHA256
  under a key derived from the gateway's seed. The envelope binds the caller, the server, the method,
  a digest of the request's parameters (RFC 8785) and an expiry ten minutes out. A retry from another
  caller, with other arguments, or after expiry, is refused. The server sees only its own state.
- **Input requests** of a kind the server may not ask for (`input`) are never relayed: the call comes
  back as a tool error instead.
- **Task ids** (the tasks extension) are bound to the caller whose call created the task. Anyone
  else's `tasks/get` is told the task does not exist, and `tasks/list` is not relayed.
- **Legacy sessions** (2025-11-25) are bound to the caller whose `initialize` opened them; a
  session id from anyone else gets 404. The server's own requests on a session's streams are relayed
  only if its `input` allows them, and refused on the client's behalf otherwise. A client's answer is
  relayed only for a request the gateway relayed to that caller, and only once.

### Headers

Every routing header a request carries must match its body, in either era, and appear only once;
otherwise the answer is 400 with error -32020, as the spec requires of servers. A modern request
must carry `MCP-Protocol-Version` (its `_meta` version), `Mcp-Method`, and `Mcp-Name` for the
methods that define it. A legacy request needs none, but may not claim a modern version or name
another method or tool. An `Mcp-Param-*` header must be one the tool declares with `x-mcp-header`,
learned from the listings the gateway relays, and carry the argument's value (numbers compared
exactly, so two large integers that round to the same float stay apart); before the gateway
has relayed the tool's definition, a client lists the tools and retries, as the spec has clients do
after a header error. The gateway relays exactly the values it checked, so nothing between it and
the server can route on a different one.

Only the protocol's headers reach a server, and only in a form that carries no data of the
caller's: the protocol version (a date), a well-formed `traceparent`, and the routing and
`Mcp-Param-*` headers of a request whose headers were checked. A notification, an answer, or a
session's stream carries no routing headers. The gateway sets `Accept` and `Content-Type` itself,
and drops free-form trace state (`tracestate`, `baggage`). The caller's `Authorization`, cookies and
anything else never reach the server, and the gateway adds its own credential if the server has
one. Redirects are not followed.

The ids a notification keeps are ones the client issued: a progress notification is rebuilt only
if it carries the progress token of the request it relates to, and keeps a subscription id only if
it is the client's own `subscriptions/listen` request.

### What the gateway does not police

The gateway gates what an agent's model can steer (tool arguments, input responses, anything a
call or read carries), and scans everything it relays for credentials. It is not a sandbox for the
client software itself: a compromised client process can signal through fields it controls, such
as JSON-RPC request ids, or through network access of its own. Run agents in a sandbox whose only
route out is the gateway.

## Delegation

A caller can present a delegation token (ADR-0017) in a `Sanitaire-Delegation` header. The gateway
accepts it only if the token's current actor is the authenticated caller and its signers are
trusted for its trust domains:

```toml
[trust_domains."example.org"]
bundle = "…"
kernels = ["<the issuing kernel's token key>"]
```

From then on the caller's authority is what the token carries, whether or not later requests
present it; a call outside it is refused as `outside-delegation`. With
`require_delegation = true`, callers are refused until they present one. `sanitaire gateway check`
prints the gateway's own token key, for other kernels to trust.

## The AuthZEN API

For enforcement points listed under `[authzen] clients`, the gateway is an AuthZEN 1.0 decision
point over the same contact graph:

```bash
curl https://gateway.example.org/access/v1/evaluation \
  -H "Authorization: Bearer $PEP_JWT_SVID" -H "X-Request-ID: 42" -d '{
  "subject":  { "type": "agent", "id": "spiffe://example.org/agent/mailer" },
  "action":   { "name": "call_tool" },
  "resource": { "type": "tool", "id": "mcp/mail/send_email" },
  "context":  { "arguments": { "to": "boss@example.com" }, "sanitaire": { "enforce": true } }
}'
```

```json
{ "decision": false,
  "context": { "reason_admin": { "403": "Sanitaire refused tool://mcp/mail/send_email for spiffe://example.org/agent/mailer: the caller has read untrusted content (fence, untrusted_authority:to)." },
               "reason_user": { "403": "Sanitaire refused this action." },
               "sanitaire": { "verdict": "deny", "reasons": ["fence", "untrusted_authority:to"], "compartment": "exposed", "policy": "…" } } }
```

- An entity whose `id` is a URI names that node; otherwise it names `<type>://<id>`. So the
  resource above is the gateway's node for the mail server's tool. Subjects are agents.
- Actions are `call_tool` (or MCP's `tools/call`, as the COAZ-MCP draft maps it),
  `request_credential` and `mint_credential`.
- `context.arguments` are labelled by the subject's state. `context.recipient` names the recipient
  of a minted credential.
- `context.sanitaire.enforce: true` means the evaluation is the action itself: the decision is
  recorded, and an exposed subject denied a high-sensitivity action becomes infected (T2). Without
  it, nothing is recorded, so asking what a subject could do is harmless.
- `context.sanitaire.delegation` presents the subject's delegation token, as the header does.
- `/access/v1/evaluations` takes defaults and `options.evaluations_semantic` (`execute_all`,
  `deny_on_first_deny`, `permit_on_first_permit`).
- `X-Request-ID` is echoed. Metadata is at `/.well-known/authzen-configuration`. Errors are
  400, 401 or 403 with a plain-text message.

AuthZEN has no way to say that data reached a subject, so enforcement points report it:

```bash
curl https://gateway.example.org/sanitaire/v1/flows -H "Authorization: Bearer $PEP_JWT_SVID" -d '{
  "subject":   { "type": "agent", "id": "spiffe://example.org/agent/mailer" },
  "resource":  { "type": "tool", "id": "mcp/notes/read_note" },
  "direction": "result"
}'
```

`result` records that the tool's output reached the subject, labelled by this gateway's profile of
its server (untrusted if unknown). `arguments` records what the subject wrote into a stateful
server. The answer is `{"recorded": true, "compartment": "exposed"}`.

## Operators

The SPIFFE IDs under `[admin] callers` may read the gateway's state and release agents:

```bash
curl https://gateway.example.org/sanitaire/v1/status -H "Authorization: Bearer $OPERATOR_JWT_SVID"
```

```bash
curl https://gateway.example.org/sanitaire/v1/release -H "Authorization: Bearer $OPERATOR_JWT_SVID" \
  -d '{"node": "spiffe://example.org/agent/mailer"}'
```

Release contains the agent and releases it into a fresh epoch, approved by a principal named after
the operator. Its context still holds what it read, so restart the agent too. Operators also reset
a server's [pins](#definitions).

The gateway's state is one evidence log in `~/.sanitaire/gateway/<name>/`, signed with the guard's
key, with a verified snapshot so a restart replays only what follows it. The gateway holds the
directory for as long as it runs. If the log cannot be written, it refuses everything until it is
restarted.

## What is not done yet

- **Credentials per caller.** Each server has one credential, the gateway's. Issuing them per caller
  through the broker, revoked when the caller is fenced, needs the broker to work against the
  gateway's kernel; so does serving the RFC 8693 exchange over HTTP.
- **Plugins for agentgateway and ContextForge.** They will call the AuthZEN API and the flows route.
- **Definitions on first sight.** Pinned definitions are vouched for as the gateway first sees
  them: a server that is malicious from the start needs `definitions = "untrusted"`. Prompt and
  resource listings are not pinned.
- **Approvals.** Escalations are refused, because the gateway has no person to ask.
- **Handles across restarts.** Sessions, tasks and request states are bound in memory, so clients
  start again after a restart.
- **`Mcp-Param-*` headers** are relayed for the server to check, not checked by the gateway.
- **Bindings are bounded, not per caller.** Ten thousand sessions, tasks and relayed requests are
  remembered at once; a caller that opens more pushes the oldest out, and their callers start again.

## Testing it

```bash
cargo test -p sanitaire-gateway
```

The tests run a gateway in front of a mock MCP server that speaks both eras and records every
request. They cover:
- SVIDs from certificate authorities generated per test, over real mutual TLS, including a forged
  certificate from another trust domain;
- exposure crossing agents through a stateful server, and an agent that read before the write
  staying clean;
- filtered tool lists, and refusals as tool errors;
- request states, tasks and legacy sessions presented by the wrong caller;
- the gateway's credential in place of the caller's;
- credentials smuggled outside a call's arguments, routing and `Mcp-Param-*` headers that disagree
  with the body in either era, notifications, and a server that rewrites a tool's description;
- delegation tokens;
- the AuthZEN API and the flows route;
- exposure surviving a restart.

The fuzz target `gateway_messages` feeds the parsers arbitrary messages, event streams, headers and
request states.

It was also checked end to end against the official Python MCP SDK (2.3.0), as both the server and
the client, in both eras:
- a confirmation round-tripped through the gateway's wrapped request state (2026-07-28) and a
  server-sent elicitation in a bound session (2025-11-25);
- a fetched page came back labelled untrusted, after which `send_email` was refused and hidden;
- a reader exposed only through notes another agent wrote was refused `send_email`, while its read
  from before the write had not exposed it.

Claude Code 2.1.283 was pointed at the gateway with its token in `.mcp.json` headers. After a page
carrying an injection came back, Claude's `send_email` was refused as a tool error, and Claude told
the user why.
