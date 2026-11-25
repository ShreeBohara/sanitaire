---
title: The authority plane
description: The broker issues short-lived credentials only to clean agents, the MCP launcher hands them to servers below the model, and a fenced agent's credentials are revoked with everything derived from them, counted done only when a probe shows each one dead.
---

The guard (Phase 3) keeps credentials away from a session once it has read untrusted content.
That only covers credentials it sees being read, and when an exposed session already held one, all
it can do is tell you to rotate it. The authority plane makes credentials something Sanitaire
issues, and can therefore take back:

- **The broker issues** short-lived, narrowly scoped credentials, and only to an agent whose session
  is clean. Issuing is a decision of the session's gate, and the secret goes to the tool runtime,
  never into the model's context.
- **The fence revokes.** When a session is exposed, infected or quarantined, every high-sensitivity
  credential it holds is revoked, with everything derived from it, parents first.
- **Probes prove it.** A revocation counts only when a probe shows the credential no longer works.
  Revocations and probes are events in the session's hash-chained evidence log, and the broker writes
  a receipt anyone can check offline.

- **Delegation chains say who acts for whom.** Every agent's authority is a delegation token whose
  hops narrow it and record what each delegator had read. Every credential carries its holder's
  chain as an RFC 8693 `act` claim.

This page grows with Phase 4. It covers the broker, with OpenBao and GitHub App backends, the
[MCP launcher](#mcp-servers) that gives servers their credentials, and
[delegation and token exchange](#delegation-and-token-exchange). AWS STS and typed declassification
come next (see [what is not done yet](#what-is-not-done-yet)). The designs are
[ADR-0015](/docs/adr/0015-broker-credentials-below-the-model-and-prove-every-revocation),
[ADR-0016](/docs/adr/0016-launch-mcp-servers-with-a-withheld-environment-and-session-bound-credentials)
and [ADR-0017](/docs/adr/0017-delegate-authority-as-biscuit-chains-the-verifier-combines).

## Configure it

The broker reads `~/.sanitaire/broker.toml` (or `$SANITAIRE_HOME/broker.toml`). The file sits in
the guard's state directory, which agents may not read or write, so an agent cannot add a
credential, widen one or point the broker elsewhere.

```toml
[backends.bao]
kind = "openbao"
address = "https://bao.internal:8200"
token_file = "~/.sanitaire/broker/openbao.token"
role = "sanitaire"            # the token role tokens are minted through

[backends.github]
kind = "github-app"
app_id = "123456"
installation_id = 7890
private_key_file = "~/.sanitaire/broker/github-app.pem"

[credentials.shop-push]
backend = "github"
repositories = ["shop"]
permissions = { contents = "write", pull_requests = "write" }

[credentials.reports]
backend = "bao"
policies = ["reports-read"]
ttl = "15m"

[revocation]
budget = "6s"                 # how long revocation may run inside a hook call
```

The broker refuses broad credentials. A GitHub credential must list its repositories and
permissions, since without them a token gets every permission the App has. An OpenBao credential
must list its policies, may never be `root`, and lasts between a minute and a day. The broker also
refuses its own token or key file if other users can read it, as ssh does. `sanitaire broker doctor`
checks the file and that each backend accepts the broker's token or key.

### OpenBao

Each credential is a token minted through a **token role**. OpenBao lets a token create children
only with a subset of its own policies (`child policies must be subset of parent`), so a
least-privilege broker token needs the role to hand out anything. The role's `allowed_policies`
also bound what a leaked broker token could mint. The broker token needs three paths and nothing
else:

```bash
bao policy write sanitaire-broker - <<'EOF'
path "auth/token/create/sanitaire"  { capabilities = ["create", "update"] }
path "auth/token/revoke-accessor"   { capabilities = ["update"] }
path "auth/token/lookup-accessor"   { capabilities = ["update"] }
EOF
bao write auth/token/roles/sanitaire allowed_policies="reports-read" renewable=true token_explicit_max_ttl=24h
bao token create -policy=sanitaire-broker -period=24h -field=token > ~/.sanitaire/broker/openbao.token
chmod 600 ~/.sanitaire/broker/openbao.token
```

Tokens get an explicit maximum TTL equal to their TTL, so the holder, which may renew itself,
cannot stretch one. The broker keeps only each token's accessor, never the token: it revokes with
`revoke-accessor` and probes with `lookup-accessor`.

### GitHub App

Create a GitHub App with the permissions your credentials will ask for, install it on the
repositories, and save its private key as `private_key_file` (mode 600). Each credential is an
installation access token limited to the configured repositories and permissions. GitHub fixes its
lifetime at an hour, and the broker checks that GitHub granted no more than it asked for. A token
can only be revoked with itself, so the broker keeps it, sealed (see below), until its revocation
is verified or it expires.

### Development secrets

`kind = "env"` hands out a static secret from the broker's environment. It cannot be revoked or
probed, so the broker never reports it revoked: when its holder is fenced, it is listed for you to
rotate, and the session's revocations do not count as complete.

## Commands

| Command | What it does |
|---|---|
| `sanitaire broker doctor` | Check `broker.toml` and that each backend accepts the broker's token or key |
| `sanitaire broker issue NAME --session ID [--agent NODE] [--from GRANT]` | Issue a credential to an agent of a guard session, if its gate allows, and print the secret. People only |
| `sanitaire broker status [--session ID]` | Every credential issued: who holds it, and whether its revocation is verified |
| `sanitaire broker revoke GRANT…` | Revoke grants and everything derived from them, and prove it. People only |
| `sanitaire broker verify [--session ID]` | Retry revocations not yet verified |
| `sanitaire broker receipt verify FILE --key KEY` | Check a receipt offline; exits 1 unless it is valid and complete |
| `sanitaire mcp run [--credential NAME=VAR]… [--env VAR[=VALUE]]… -- COMMAND…` | Run an MCP server behind the launcher: put this in the MCP configuration instead of the server |
| `sanitaire guard key` | Print the checkpoint public key that logs and receipts are signed with |

The guard denies agents `issue`, `revoke`, `verify`, `doctor` and `sanitaire mcp run`. `issue` and
`revoke` also refuse to run unless a person is at a terminal they opened themselves, the check
`sanitaire guard approve` uses.

## How issuing works

1. The broker locks the session and asks its gate whether the holder may obtain a new grant
   (`request_credential`). For a derived grant it also asks whether the parent's holder may mint it
   for the holder (`mint_credential`). An exposed, infected or quarantined agent is refused, and
   nothing is minted.
2. The backend mints the credential. A derived credential may not ask for more than its parent: no
   policy, repository or permission level the parent lacks, and no life beyond the parent's.
   OpenBao takes a shorter TTL. GitHub tokens always last an hour, so a GitHub credential can only be
   derived within a minute of its parent being minted, and a backend that returns a later expiry
   anyway has the new credential revoked again.
3. **Calibration.** The broker probes the new credential at once and requires the probe to see it
   live. A probe that cannot tell live from dead would later "prove" every revocation, so if it
   cannot see a fresh credential live, the broker revokes the credential and refuses. We met this
   case on a real server: an OpenBao token created without the `default` policy gets `403` from
   `lookup-self` while it works.
4. The grant is recorded in the holder's evidence log as its own `credential` node, linked by a
   `derives` edge from the configured credential (or the parent grant), and the gate's decision makes
   the holder hold it. The session stays locked from step 1 to here, so it cannot become exposed in
   between. If recording fails, the credential is revoked again.

Because each grant is its own node, fencing a holder revokes that holder's grants and what was
derived from them, not every grant minted under the same configuration.

## How revocation works

When the fence requests revocation (semantics §4.3, §8), the guard appends the broker's credentials
to a queue in the session's directory, right after the log entries and under the same lock. A hook
killed at that point loses nothing. After the hook call commits, the broker carries the queue out,
outside the session's lock, within the configured budget:

1. **Revoke the closure, parents first, with the broker's own authority.** The kernel lists the
   closure in dependency order (§8.2). The broker never asks the holder to revoke anything. GitHub
   has no token hierarchy, so a token derived from another keeps working after its parent is
   revoked; the broker revokes each member itself. OpenBao revokes a token's children with it, but
   the broker still revokes and probes each one.
2. **Probe until dead.** Each revoked credential is probed with backoff (250 ms, doubling, at most a
   minute). Only a probe that sees it dead records `revocation_probed` with `verified: true`:

   | Backend | Probe | Live | Dead | Neither |
   |---|---|---|---|---|
   | OpenBao | `lookup-accessor` with the broker's token | `200` | `400 invalid accessor` | anything else |
   | GitHub | `GET /installation/repositories` with the token itself | `200` | `401` | `403` (rate limits, IP allow lists, SSO), errors |
   | Env | none | | | always: rotate it |

3. **Record and report.** The probes go into the holder's evidence log, and the hook's notice says
   what was revoked and how long it took. A revocation leaves the queue only once the probe that
   proved it is in the log, so a failed write is retried rather than lost.
   The **zombie window** is the time from the request to the probe that saw the credential dead.
   Revocations still unverified when the budget runs out stay queued. They are retried on the
   session's later hook calls and by `sanitaire broker verify`, and after twelve probes that still
   see the credential live it is reported as a zombie, so rotate whatever minted it.

Sessions that hold no broker credentials pay nothing: the check is two `stat` calls. A hook call
never waits for another broker process. If one is already at work, the queue keeps until a later
call.

Revocation normally happens the moment a session is first exposed. Releasing a session
(`sanitaire guard release`, `/clear`) passes it through quarantine, whose fence catches any
credential still held. The CLI's release runs the broker straight away; a release from the terminal
UI leaves it to the session's next hook call or `sanitaire broker verify`.

## MCP servers

Agents get broker credentials through the MCP servers they use. Put the launcher in the MCP
configuration in place of the server:

```json
{
  "mcpServers": {
    "github": {
      "command": "sanitaire",
      "args": ["mcp", "run", "--credential", "shop-push=GITHUB_PERSONAL_ACCESS_TOKEN",
               "--", "github-mcp-server", "stdio"]
    }
  }
}
```

The launcher starts the real server as its child and relays MCP between them:

- **It withholds the environment.** Claude Code gives every MCP server its whole environment. In our
  probe that was 81 variables, including tokens belonging to the process that started Claude Code.
  The server gets only an allowlist (the search path, home, user, shell, locale, terminal, temporary
  directories, what Windows needs to start a process, and CA bundle paths), plus what `--env VAR`
  passes through or `--env VAR=VALUE` sets. The names of the variables withheld, never their
  values, go to standard error. `--keep-env` passes everything through and cannot be combined with
  `--credential`.
- **It issues credentials for the session, once it is sure which one.** Claude Code sets
  `CLAUDE_CODE_SESSION_ID` for the server, and the guard's `SessionStart` hook records which session
  the Claude process is running. Claude Code starts MCP servers a second or two before
  `SessionStart`, and waits for them. So the launcher holds the client's `initialize` until the two
  agree, then issues each credential through the session's gate and starts the server with it. If
  they do not agree within ten seconds, the server starts without broker credentials, and its calls
  are refused with the reason.
- **It gates every message.** Everything the client sends except the session's plumbing (the
  handshake, `ping`, cancellation, roots changing, `tools/list`) goes through the gate:
  `resources/read` and `prompts/get` can use a credential as surely as `tools/call`. Lines that are
  not one JSON-RPC message are refused, not relayed. Once any agent in the session is exposed,
  infected or quarantined, a call is refused with `isError` and the reason, and other requests get
  an error. The server's credentials are revoked with proof if the fence has not already done it.
  The fence revokes what the main agent holds, so the launcher is what catches an exposed subagent.
  It also checks every two seconds, busy or idle. It revokes the server's credentials as soon as the
  session is fenced or Claude Code has moved on to another session, without waiting for a
  request.
- **It brings fresh credentials without the client noticing.** When the session is released, or
  Claude Code moves on to a new session after `/clear`, the next call does three things. It revokes
  what the server still holds, issues credentials for the session now running, and restarts the
  server with them, replaying the MCP handshake. A credential an operator revoked while the session
  stayed clean is not reissued.
- **It revokes on the way out.** When Claude Code closes the server, its credentials are revoked.

List a credentialed server in `sources.trusted_mcp_servers` only if nobody else can steer its
results. A GitHub server returns issues anyone can write, and the guard rightly treats its results
as untrusted reads. That is the defense against the GitHub MCP leak: reading the issue exposes the
session, and the server's write token is revoked before the call that would leak the repository.

We tested this in a real Claude Code 2.1.283 session, with the guard's hooks installed and an
OpenBao credential behind the launcher. The first call found its credential held. After the model
fetched a web page, the hook revoked the token, and a probe saw it dead as soon as it was
requested. The next call was refused with the reason, which the model passed on. The receipt
verified, and OpenBao itself refused the token afterwards.

Limits:
- **A server can still leak what it is given.** A server whose tools run commands can print its own
  environment. Give credentials only to servers that do not.
- **Calls are refused; tools are not hidden.** In our probe, Claude Code did not read the tool list
  again after `notifications/tools/list_changed`.
- **Run `sanitaire` directly as the server's command.** The launcher confirms the session through
  its parent process, which must be Claude Code. On Windows it cannot check that, so servers start
  without broker credentials there, though the environment is still withheld.
- **The launcher relays whatever protocol version the two sides agree on.** Claude Code 2.1.283
  speaks MCP 2025-11-25.

## Delegation and token exchange

The guard hands every agent its authority as a delegation token (semantics §5.5,
[ADR-0017](/docs/adr/0017-delegate-authority-as-biscuit-chains-the-verifier-combines)). When a
session opens, the main conversation gets yours: all authority, for seven days, renewed within an
hour of expiry. Each subagent gets a hop from its parent, which the guard's kernel co-signs with the
parent's compartment. A subagent started after the conversation read a web page therefore holds a
token that says so. `/clear`, and an operator's release, pass through quarantine. That revokes the
old delegations and everything handed on from them, and every agent gets a fresh one.
`sanitaire guard log` shows each `delegated` and `delegation_revoked` event.

Every credential the broker issues records the holder's chain:
- In the grant: `principal`, and `act`, the chain as an RFC 8693 actor claim with the holder
  outermost.
- In OpenBao, the token's own metadata: `sanitaire_principal`, and `sanitaire_act` (the claim as
  JSON) beside `sanitaire_grant`. OpenBao's lookups and audit records therefore say on whose behalf,
  and through which agents, each token was issued.

A GitHub installation token cannot carry metadata, so its chain lives in the grant and the receipt.

A delegation token can also be traded for a credential through OAuth 2.0 Token Exchange (RFC 8693):

```bash
sanitaire broker exchange --session 5f0c1e9a-… < request.txt
```

The request is RFC 8693's form, with these parameters:
- `grant_type=urn:ietf:params:oauth:grant-type:token-exchange`;
- `subject_token`: a delegation token;
- `subject_token_type=urn:sanitaire:params:oauth:token-type:delegation`;
- the credential, as `resource=credential://broker/<name>` or `audience=<name>`.

The token's current actor holds the credential, and both the token's grants and that agent's gate
must allow it. The response is RFC 8693's:

```json
{"access_token": "…", "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
 "token_type": "Bearer", "expires_in": 899, "sanitaire_grant": "g-…"}
```

A refusal is RFC 8693's error response, and the command exits 1:
- `invalid_request`: a token that does not verify, or a credential the token or the gate does not
  allow;
- `invalid_target`: an unknown or missing credential;
- `invalid_scope`: a request that names a scope, because scopes are configured;
- `unsupported_grant_type`: any other grant type;
- `server_error`: a backend that failed.

Actor tokens are refused: the actor is the one a kernel co-signed. Like `issue`, `exchange` prints a
secret: only a person can run it, and agents are denied it. Programs use `Broker::exchange`. The
[gateway](/docs/gateway#token-exchange) serves the same exchange at `/oauth2/token` to callers that
prove a SPIFFE identity, issuing in its own contact graph.

## Receipts

Once nothing is pending, the broker signs a checkpoint over the session's log and writes
`~/.sanitaire/broker/receipts/<session>-<seq>.json`. The receipt holds the whole log up to that
checkpoint and a `Receipt` naming the probes that verified each revocation. To check one:

```bash
sanitaire guard key                                  # on the machine that wrote it: the key and its id
sanitaire broker receipt verify receipt.json --key <the key's 64 hex digits>
```

`--key` is required, and only the whole key counts. Without a pin, anyone could re-sign a doctored
log with a key of their own. The `ed25519:…` identifier is only a 64-bit hash, so it is shown for
recognition but refused as a pin.

Verification needs nothing but the file and the key. It checks that:
- the hash chain links from the first entry, and the checkpoint signature is valid;
- the revoked set is closed under `derives` (INV-4), and within each batch of requests every parent
  was requested before its children (§8.2);
- no agent left exposed, infected or quarantined still holds a high-sensitivity credential whose
  revocation was never requested (INV-1);
- every probe the receipt names exists and verified, and every revocation of a brokered credential
  has a probe that saw it dead (INV-5).

A receipt carries the session's whole evidence log: the paths, hosts and commands the session
touched. Share it with whoever you would show that log to.

A receipt is **valid** when the first three hold, and **complete** when every brokered revocation
was also proven. Credentials the session held that the broker did not issue (a key file it read, a
token printed by `gh auth token`) are listed for you to rotate. Nobody probed them, so they do not
count either way.

## Secrets the broker keeps

As few as possible, and only while revocation needs them. OpenBao revocations go by accessor, so
the broker keeps no OpenBao secret at all. A GitHub installation token can only be revoked with
itself, so it is kept, sealed with ChaCha20-Poly1305 under a key derived from the guard's key seed
and bound to its grant, and erased once its revocation is verified or it expires. Once a token's
secret is gone, nothing can probe it. So a token that expired before its revocation was requested
is settled by the expiry GitHub set, and its log entry says that rather than citing a probe. The grant files
are mode 600 in a mode-700 directory. Sealing protects copies of the store, such as backups and
sync, not a process that can read the key seed. As with the guard's logs, the sandbox must keep
agents out of the state directory.

These choices follow two broker failures. A breach of Composio's broker exposed more than ten
thousand stored credentials, so the broker stores as few secrets as possible, for as short a time
as possible. ContextForge let a client header override the upstream credential, so no holder can
supply, name or override the credential the broker issues.

## What is not done yet

- **`git push`.** A git credential helper would issue pushes their own credential, but git runs it
  inside the agent's sandbox, which cannot read the broker's state. It needs to reach a process
  outside the sandbox, such as the launcher.
- **No credentials for exposed sessions, even for an approved action.** A push you approve in an
  exposed session runs with whatever credentials your machine already has. A credential bound to one
  approved action is typed declassification, a later milestone.
- **AWS STS and 1Password.** STS credentials cannot be revoked one by one. The plan is an inline deny
  on the role scoped to the session's `aws:userid`, and a probe that the session's own policy
  allows. `sts:GetCallerIdentity` cannot be that probe: it succeeds even under an explicit deny.
- **Delegation across kernels.** Kernels do not share delegation revocations yet. Until the control
  plane distributes them, a revoked delegation stays usable in another kernel until it expires,
  at most seven days. The [gateway](/docs/gateway) checks callers' SVIDs and accepts a delegation
  only from its current actor, and the broker issues through it: each caller's own credentials
  ([ADR-0019](/docs/adr/0019-issue-gateway-credentials-per-caller-through-the-brokers-ledger)).
- **Narrower subagents.** The guard hands every subagent its parent's whole authority, because it
  gates sinks, not every tool call. Integrations through the kernel API can narrow each hop.
- **Windows** has no file modes, so the broker cannot refuse a key file other users can read.

## Testing it

`cargo test -p sanitaire-mcp` runs the launcher against an in-process fake MCP server and the
broker's mock GitHub, covering restarts, refusals, `/clear`, an exposed subagent and a spoofed
session id. A test in `crates/cli/tests/mcp_cli.rs` runs the real binary in front of a shell MCP
server. `cargo test -p sanitaire-broker` runs the broker against mock GitHub and OpenBao servers
that keep real state. The mock GitHub checks the App JWT's RS256 signature, and the mocks can misbehave on
purpose: revoke slowly, never revoke, grant more than asked, refuse lookups. CI also runs it
against a real OpenBao dev server (`crates/broker/tests/openbao_live.rs`). That run sets up the
role and least-privilege broker token above and requires every revocation to be proven, OpenBao
to refuse the revoked tokens, and the receipt to verify.
