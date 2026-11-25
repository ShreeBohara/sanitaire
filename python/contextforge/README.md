# sanitaire-contextforge

Pre-alpha. A plugin for IBM's ContextForge MCP gateway that makes it an enforcement point for a
Sanitaire gateway (ADR-0020):
- **Before.** Every tool call, resource read and prompt fetch is asked of Sanitaire's AuthZEN 1.0
  decision API, with what the call sends. The decision is the action itself, so Sanitaire records
  it. A refusal blocks the call, and an MCP client gets it as a tool error carrying Sanitaire's
  explanation.
- **After.** Whatever comes back is reported to Sanitaire before the caller sees it: a result, an
  upstream error ContextForge turned into a result, a resource or a prompt. The answer is also
  recorded with the decision, so what a post hook cannot block (a timeout's answer) is covered. A
  caller that reads an untrusted server's answer is then exposed, and Sanitaire refuses its
  high-sensitivity calls from then on, whichever gateway they come through.
- **Failures.** If Sanitaire cannot be asked, the call is refused. If a result cannot be reported,
  it is withheld. This holds whatever `fail_on_plugin_error` says: the plugin turns every error
  into a refusal itself.

The labels come from the Sanitaire gateway's profile of each server in its `gateway.toml`. A
server ContextForge relays needs an entry there without a `url`; one with no entry is untrusted,
and its tools are high sensitivity.

## Configure

In ContextForge's `plugins/config.yaml`:

```yaml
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
      gateways:
        "4f2a9c0e8b7d4e1f9a3b5c6d7e8f9012": "notes"
```

- `url` is the Sanitaire gateway.
- `token_file` holds this ContextForge's JWT-SVID, with the Sanitaire gateway as its audience. It is
  read again whenever it changes. For mutual TLS instead, give `cert` and `key` (and `ca` for
  authorities other than the system's).
- `subject` names each caller in Sanitaire's contact graph. `{id}` is the user ContextForge
  authenticated, by email. Give every agent an identity of its own: agents that share one share
  exposure.
- `gateways` maps ContextForge's upstream gateways, by id, to Sanitaire's server names. Find a
  gateway's id with ContextForge's `GET /gateways`. A server's label decides whether reading it
  exposes a caller, so the plugin attributes an answer to a server only by what neither the
  server nor the client chooses: a tool call carries its gateway's id and the tool's upstream name
  from ContextForge's own records. Slugs and display names are not used, because users choose them
  and they are not unique.
- Resources and prompts are always from `contextforge-unmapped`: ContextForge 1.1 tells their
  hooks only a URI or a name, which upstream servers and clients choose. So is a tool of an
  unlisted gateway, or of a gateway ContextForge's records disagree about. The Sanitaire gateway
  treats `contextforge-unmapped` as any server it does not know: untrusted, and high sensitivity.
  Reading a resource or prompt through ContextForge therefore exposes the caller, and an exposed
  caller is refused them.
- Run it after any plugin that rewrites a call (a lower `priority` runs first), so the call it
  decided is the call that is made.

On the Sanitaire side, list ContextForge's SPIFFE ID as an enforcement point, and hold it to the
callers it fronts:

```toml
[authzen]
clients = ["spiffe://example.org/contextforge"]

[authzen.subjects]
"spiffe://example.org/contextforge" = ["agent://contextforge/*"]

[servers.notes]               # relayed by ContextForge, so no url
integrity = "trusted"
stateful = true
```

## Test

```bash
just test-contextforge
```

The tests run the plugin against a real Sanitaire gateway (the `sanitaire` binary). They use
ContextForge's plugin framework (cpex) where it is installed, and otherwise a stand-in that mirrors
the classes the plugin touches; the test output says which.
