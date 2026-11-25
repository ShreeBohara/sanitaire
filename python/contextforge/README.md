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
      servers:
        notes-server: "notes"
      resources:
        "notes://": "notes"
```

- `url` is the Sanitaire gateway.
- `token_file` holds this ContextForge's JWT-SVID, with the Sanitaire gateway as its audience. It is
  read again whenever it changes. For mutual TLS instead, give `cert` and `key` (and `ca` for
  authorities other than the system's).
- `subject` names each caller in Sanitaire's contact graph. `{id}` is the user ContextForge
  authenticated, by email. Give every agent an identity of its own: agents that share one share
  exposure.
- `servers` maps ContextForge's upstream gateways, by slug, name or id, to Sanitaire's server
  names. A tool call carries its gateway; a prompt's name starts with its gateway's slug and
  `separator` (ContextForge's `GATEWAY_TOOL_NAME_SEPARATOR`, `-` by default). A gateway not listed
  keeps its own slug.
- `resources` maps resource URI prefixes to Sanitaire's server names, because ContextForge tells a
  resource hook only the URI. The longest prefix wins.
- Whatever the plugin cannot attribute goes to `contextforge-unmapped`. The Sanitaire gateway treats
  it as any server it does not know, unless you give it a profile by that name.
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
