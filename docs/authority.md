---
title: The authority plane
description: The broker issues short-lived credentials only to clean agents, the MCP launcher hands them to servers below the model, and a fenced agent's high-sensitivity credentials are revoked. A receipt says which were proven dead, which only expired and which could not be revoked.
---

The guard (Phase 3) keeps credentials away from a session once it has read untrusted content.
That only covers credentials it sees being read, and when an exposed session already held one, all
it can do is tell you to rotate it. The authority plane makes credentials something Sanitaire
issues, and can therefore take back:

- **The broker issues** short-lived, narrowly scoped credentials, and only to an agent whose session
  is clean. Issuing is a decision of the session's gate, and the secret goes to the tool runtime,
  never into the model's context.
- **The fence revokes.** When a session is exposed, infected or quarantined, the broker revokes the
  high-sensitivity credentials it issued to it. If an operator chained one credential to another,
  the parent goes first.
- **Probes prove it.** A revocation is proven only when a probe shows the credential no longer works.
  Revocations and probes are events in the session's hash-chained evidence log, and the broker writes
  a receipt anyone can check offline.
- **Delegation chains say who acts for whom.** Every agent's authority is a delegation token whose
  hops narrow it and record what each delegator had read. Every credential carries its holder's
  chain as an RFC 8693 `act` claim.

In short: Sanitaire revokes the high-sensitivity credentials it issued to the agent and checks each
one. Once none of an incident's is open any more, a receipt says which were proven dead, which only
expired and which could not be revoked. Until then, `sanitaire broker status` shows what is open. For
credentials it did not issue, Sanitaire tells you what to rotate.

This page grows with Phase 4. It covers the broker, with OpenBao and GitHub App backends, the
[MCP launcher](#mcp-servers) that gives servers their credentials, and
[delegation and token exchange](#delegation-and-token-exchange). AWS STS and typed declassification
come next (see [what is not done yet](#what-is-not-done-yet)). The designs are
[ADR-0015](/docs/adr/0015-broker-credentials-below-the-model-and-prove-every-revocation),
[ADR-0016](/docs/adr/0016-launch-mcp-servers-with-a-withheld-environment-and-session-bound-credentials),
[ADR-0017](/docs/adr/0017-delegate-authority-as-biscuit-chains-the-verifier-combines)
and [ADR-0024](/docs/adr/0024-say-only-what-was-proven-about-a-revocation-and-finish-every-one).

## Configure it

The broker reads `~/.sanitaire/broker.toml` (or `$SANITAIRE_HOME/broker.toml`). The file sits in
the guard's state directory, which agents may not read or write, so an agent cannot add a
credential, widen one or point the broker elsewhere. Paths of files start with `/` or `~/`, and an
address is a server and a path at most. An error about the file names the line or the setting, never
the value, as somebody may have pasted a token there.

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
must list its policies, in lower case as OpenBao keeps them, may never be `root`, and lasts between
a minute and a day. The broker also refuses its own token or key file if other users can read it, as
ssh does. `sanitaire broker doctor` checks the file and that each backend accepts the broker's token
or key.

### OpenBao

Each credential is a token minted through a **token role**. OpenBao lets a token create children
only with a subset of its own policies (`child policies must be subset of parent`), so a
least-privilege broker token needs the role to hand out anything. The role's `allowed_policies`
also bound what a leaked broker token could mint. The broker token needs three paths, and OpenBao's
`default` policy, which it gets unless you say otherwise and which lets it look itself up:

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

The grant records the expiry OpenBao states, not the one asked for. A lease of `0`, or one longer than
a date can say, is recorded as never expiring.

Tokens get an explicit maximum TTL equal to their TTL, so the holder, which may renew itself,
cannot stretch one. The broker keeps only each token's accessor, never the token: it revokes with
`revoke-accessor` and probes with `lookup-accessor`.

### GitHub App

Create a GitHub App with the permissions your credentials will ask for, install it on the
repositories, and save its private key as `private_key_file` (mode 600). Each credential is an
installation access token limited to the configured repositories and permissions. GitHub fixes its
lifetime at an hour, and the broker checks that GitHub granted no more than it asked for. A token
can only be revoked and probed with itself, so the broker keeps it, sealed (see
[below](#secrets-the-broker-keeps)).

### Development secrets

`kind = "env"` hands out a static secret from the broker's environment. It cannot be revoked or
probed, so the broker never reports it revoked: when its holder is fenced, it is listed for you to
rotate, and the session's revocations do not count as complete.

## Commands

| Command | What it does |
|---|---|
| `sanitaire broker doctor` | Check `broker.toml` and that each backend accepts the broker's token or key |
| `sanitaire broker issue NAME --session ID [--agent NODE] [--from GRANT]` | Issue a credential to an agent of a guard session, if its gate allows, and print the secret. People only |
| `sanitaire broker status [--session ID]` | Every credential issued: who holds it, and how far its revocation got. It reads files and retries nothing |
| `sanitaire broker revoke GRANT…` | Revoke grants and everything derived from them, and probe each one. People only |
| `sanitaire broker verify [--session ID]` | Retry revocations not yet verified |
| `sanitaire broker receipt verify FILE --key KEY` | Check a receipt offline; exits 1 unless it is valid and complete |
| `sanitaire mcp run [--credential NAME=VAR]… [--env VAR[=VALUE]]… [--no-renew] -- COMMAND…` | Run an MCP server behind the launcher: put this in the MCP configuration instead of the server |
| `sanitaire guard key` | Print the checkpoint public key that logs and receipts are signed with |

Exit codes follow what is recorded, not what one run did:
- `broker revoke`, and `broker verify --session`, exit 0 only if every revocation in the session's
  log is proven dead, whoever did the work, and the broker's records can all be read and show no
  other that is not. They list each one that is not, and why.
- `broker verify` for all sessions exits 0 only if no revocation is still open, by the broker's records
  or by any session's log. Ones closed without proof are counted but do not fail it, or one expired
  token would fail it for good. It does fail for good if the broker lost its record of an open one:
  nothing here can revoke that credential, so revoke it at its issuer. So does a log that requests a
  revocation and cannot be read, whatever the broker's records say.
- `broker verify` exits 1 and names a credential that may still work if a request to revoke it may be
  lost: the session's `session.json` is gone or cannot be read, or its log does not show that the
  credential was issued, or `session.json` says that its holder read untrusted content and the log
  shows no request, unless the credential is of low sensitivity. One that is still being issued is not
  named. It counts the others that may still work, for which no request is on record. That is not an
  error.
- It cannot see that an operator's request is missing from a log that still shows the issue, or a
  fence's if `session.json` was made anew as well. Nor can it see that the broker's record of a
  credential is gone. It does not read a gateway's log, only the broker's records of what
  the gateway issued.
- Any error exits 1.

The guard denies agents `issue`, `revoke`, `verify`, `doctor` and `sanitaire mcp run`. `issue` and
`revoke` also refuse to run unless a person is at a terminal they opened themselves, the check
`sanitaire guard approve` uses.

## How issuing works

1. The broker asks the session's gate whether the holder may obtain a new grant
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
   `lookup-self` while it works. The control request described [below](#how-revocation-works) must be
   granted too. A credential refused before it is on record, here or in step 2, was never handed out,
   and the broker tries once to revoke it. If that fails too, the error says to revoke it by hand:
   nothing tries again, `broker verify` does not know about it, and it works until it expires. A server
   that fails both can leave one behind at each call.
4. The grant is recorded in the holder's evidence log as its own `credential` node, linked by a
   `derives` edge from the configured credential (or the parent grant), and the gate's decision
   makes the holder hold it. The session is not locked while the credential is minted, so a slow
   server holds up no hook. Instead the gate is asked again here, with the session locked until the
   grant is recorded. If the holder became exposed in between, or recording fails, nobody ever
   receives the credential, and its revocation is requested at once. It is tried right away. Until a
   probe shows the credential dead it stays open like any other: later hook calls and `broker verify`
   go on with it, and `broker revoke` works on it. Unless recording failed halfway, the log never
   named the credential, so neither the log nor a receipt says what became of it. The broker's own
   record does, and `status` shows it. If the disk is too full to update that record, the broker
   revokes the credential, and removes the record if a probe sees it dead and the log does not name
   it.

Because each grant is its own node, fencing a holder revokes that holder's grants and what was
derived from them, not every grant minted under the same configuration.

## How revocation works

When the fence requests revocation (semantics §4.3, §8), the guard appends the broker's credentials
to a queue in the session's directory, right after the log entries and under the same lock. The log
decides what is owed: a hook killed between the two leaves the request in the log, and the next hook
call finds it there. After the hook call commits, the broker carries the queue out,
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
   | GitHub | `GET /installation/repositories` with the token itself | `200` | `401 Bad credentials` | any other `401`, `403` (rate limits, IP allow lists, SSO), errors |
   | Env | none | | | always: rotate it |

   A dead answer counts only if it came from the server that issued the credential:
   - **The address must be the one recorded at issue.** If `broker.toml` names another server by then,
     the broker sends it nothing. The revocation stays open, and the notice names both addresses.
     Point the backend back, or revoke the credential by hand where it was issued. Changing the
     address of a server that moved has the same effect on credentials it issued before.
   - **A control request must be granted.** Right after a dead answer, the broker asks the same server
     for something it must grant: the App's own installation with the App's JWT, or `lookup-self` with
     the broker's own OpenBao token. A proxy that refuses everything fails this, and the log says what
     came back.

3. **Record and report.** The probes go into the holder's evidence log, and the hook's notice says
   what was revoked and how long it took. A revocation leaves the queue only once the probe that
   proved it is in the log, so a failed write is retried rather than lost.
   The **zombie window** is the time from the first request to the probe that saw the credential
   dead. If the log did not take that request, or took one only later, the time comes from the
   broker's own record, and the receipt says so. So it is if `broker revoke` was stopped while it
   waited. If the machine's clock was set back in between, or that time cannot be right, the notice
   and the receipt say that the window cannot be measured. A smaller correction, by less than the
   time that passed, only makes the window look shorter, and nothing shows it. As soon as one probe
   sees the credential live, the notice and `status` say it is still working. After twelve such
   probes they add the advice to rotate whatever minted it.

Every revocation ends in one of these ways, and only the first is proof:

| Outcome | What happened |
|---|---|
| Proven dead | A probe ran and saw it dead. If the first such probe came after the credential's expiry, the receipt adds that nothing shows the revocation itself worked |
| Expired | Its expiry passed, and no probe saw it dead. The log records `revocation_closed`, not a probe |
| Cannot be revoked | The backend has no way to revoke it: rotate it |

If the revocation of a credential was requested, it is still probed for a day after it expires, and
once more before the broker gives up its secret, however late that is. If that last probe cannot run,
because the backend, its key or the secret is gone, the revocation ends as expired, and the log says
why. If a probe sees one working *after* its expiry, the revocation stays open, the broker keeps
probing, and the notice says so.

### Who finishes what is left open

Nothing runs in the background. What a call could not finish within its budget is retried by:
- **any later hook call of any session on the machine.** A session's own work comes first, with
  the whole budget. Only if the session is clean, and nothing is due but credentials the launcher
  replaced or gave back as it left, or the broker cannot save its files, does a call spend at most
  about a second on it. If it has none, a
  call spends as long on what other sessions left open, and says how it came out. A session whose
  files another process is using right now is left for a later call. This is how a session that has
  ended still gets its credentials revoked;
- **`sanitaire broker verify`,** which retries everything at once.

If neither runs, nobody retries, and the credential works until it expires. One proof takes two
answers, to the revocation and to the probe. So a server that needs more than about half a second for
each is only waited for by `broker verify`, and by the session's own hooks if a fence or a person asked
for the revocation. The launcher does not get that far either: Claude Code gives it half a second as
it leaves. It puts its request on the broker's own record first, without waiting for anything, so a
later call finds it even if the launcher is killed.

A fence asks for every high-sensitivity credential of the agent that the session's log names. If the
log is lost, the session's next hook call while it is exposed, or `broker verify`, asks for what the
broker issued to the session as well, up to a day after its expiry, which a server may not heed. If
the broker's list of that (`broker/issued/`) was cut short too, nobody asks, but `broker verify` names
each credential that is missing there and exits 1. A credential that expired without anybody asking
for its revocation counts as dead: nothing probes it, and `broker verify` does not name it.

If a session's `session.json` is gone, nothing can be added to its log, and no receipt is written.
What was requested before that is still revoked and probed. `broker revoke` still works too, also on
what was derived from the grant: the broker keeps the request in its own record. The outcome is then
in that record, which `broker status` shows, and `broker verify` goes by that. If the file comes back,
`broker verify` adds the outcome of every request the log has. If the log cannot take a request for
another reason, such as a damaged file, the credential is revoked all the same. The command then says
so and exits 1.

If `broker revoke` is stopped before the log has its request, a later hook or `broker verify` puts
the request into the log and carries it out. The receipt counts from the first request, by the
broker's own record. If the log cannot take the request then either, the outcome is in the broker's
record alone, and there is no receipt.

Failed tries wait like probes do: 250 ms, doubling, at most a minute, or an hour once the credential
has expired. The waits are on disk, so sessions share them. A longer one was written while the clock
was wrong, and does not count. Credentials that are still valid go before expired ones.

A grant's record or a note of the broker's that cannot be read is named, not left out. A hook call
names it once per session, whichever session it belongs to. If it is a grant's record, the
revocation stays open until the file can be read again, and `broker status`, `broker revoke` and
`broker verify` name it and exit 1 for every session, because nothing says whose it is. Restore the
file. If you cannot, revoke the credential at its issuer, or wait until it has expired, and delete
the file. If it is one of the broker's notes of what is left to do, that session's work is gone
through again and the note rewritten. Other sessions' hooks say nothing about two things: a
`broker.toml` that cannot be read, and a requested revocation whose record is gone. The hooks of the
session concerned and `broker verify` report both. If the broker's whole `broker/pending` folder
cannot be read or written, every hook call says so, not just the first, because no note can be
written again.

A call with nothing to do pays for a few file checks. Once per session, a call also looks through the
logs of other sessions that still hold credentials, for requests that a killed hook never queued. A
hook call never waits for another broker process. If one is already at work, the rest keeps until a
later call.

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
  an error. The server's credentials are revoked and probed if the fence has not already done it.
  The fence revokes what the main agent holds, so the launcher is what catches an exposed subagent.
  It also checks every two seconds, busy or idle. It revokes the server's credentials as soon as the
  session is fenced or Claude Code has moved on to another session, without waiting for a
  request.
- **It brings fresh credentials without the client noticing.** When the session is released, or
  Claude Code moves on to a new session after `/clear`, the next call does three things. It revokes
  what the server still holds, issues credentials for the session now running, and restarts the
  server with them, replaying the MCP handshake. A credential an operator revoked while the session
  stayed clean is not reissued. If that happens while it is being replaced, its replacement is
  revoked too. If the server was given several credentials, the others are also revoked, as its calls
  are refused from then on.
- **It renews credentials before they expire.** Renewing is issuing: the session's gate is asked
  again, and the server is restarted with the new credential. This happens when a call arrives with
  less than five minutes left, or a quarter of the credential's life, and no other call is running.
  In the last minute, new calls wait for the running ones, which get until just before the expiry.
  One cut off then is told that it may or may not have completed: check before repeating it. While
  it waits, your answers to the server's questions and your cancellations still go to the old
  server. A call you cancel while it is held back is dropped: no server sees it. Every other call
  held back gets an answer, also if the server dies meanwhile or does not start again. The old server
  gets up to three seconds to end, and what it still answers in that time is passed on. The restart
  takes back the questions left open, so that no answer reaches a server that did not ask. The old
  credential is revoked right after the restart, without a receipt. That holds up the next call for
  at most about a second; a later hook call finishes the rest. If the old credential's record cannot
  be read just then, the launcher tries again when it leaves. If no fresh credential is issued, the
  server keeps the old one until it expires; then calls are refused with the reason. If one is, the
  old server is stopped before the new one starts. A new one that does not start is tried once more.
  If that fails too, the launcher revokes both credentials and leaves, with the reason: reconnect
  the server (/mcp).
- **It does not guess about a credential whose record is damaged or gone.** Nothing then says whether it
  was revoked or has expired, so calls are refused with the reason. Restore the file, or reconnect the
  server (/mcp) for a fresh credential. The old one cannot be revoked without its record, and may work
  until it expires.
- **It revokes on the way out.** When Claude Code closes the server, or the server exits, the launcher
  puts the revocations on record and then carries them out. Claude Code gives it half a second:
  `SIGINT`, `SIGTERM` 100 ms later, `SIGKILL` 400 ms after that, says
  [its documentation](https://code.claude.com/docs/en/mcp). If that is too short, a later hook call of
  any session finishes the work.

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
- **A restart loses what the server kept in memory.** The launcher replays the handshake, nothing else.
  For a server that keeps state, `--no-renew` leaves it running, and its calls are refused once its
  credential has expired.
- **A restart can start different code,** as with `npx some-server@latest`. The launcher compares the
  server's name, version and capabilities with what the first one said, and reports a difference on
  standard error, which Claude Code keeps in the server's log.
- **Killed before it can put a revocation on record, the launcher leaves credentials nobody asked to
  revoke.** They work until they expire. When Claude Code was stopped during a renewal at a slow
  server, the old credential was revoked and the one being issued was left, with no word about it.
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

Each **incident** gets its own receipt: one fence, or one request by an operator. Once every
revocation of the incident has ended, the broker signs a checkpoint over the session's log and writes
`~/.sanitaire/broker/receipts/<session>-<seq>.json`. The receipt holds the whole log up to that
checkpoint and a `Receipt` naming the incident and the probes. The broker then signs the receipt
itself with the same key. To check one, print the key and its id on the machine that wrote it. Then
verify the receipt on any machine, with the key's 64 hex digits as `KEY`:

```bash
sanitaire guard key
sanitaire broker receipt verify receipt.json --key KEY
```

`--key` is required, and only the whole key counts. Without a pin, anyone could re-sign a doctored
log with a key of their own. The `ed25519:…` identifier is only a 64-bit hash, so it is shown for
recognition but refused as a pin.

Verification needs nothing but the file and the key. It checks that:
- the hash chain links from the first entry, and the checkpoint signature is valid;
- the receipt's own signature is valid, so nothing in it was changed, left out or taken from another
  receipt;
- the revoked set is closed under `derives` (INV-4), and within each batch of requests every parent
  was requested before its children (§8.2);
- no agent left exposed, infected or quarantined still holds a high-sensitivity credential whose
  revocation was never requested (INV-1);
- the incident is in the log, and the first exposed agent the receipt names is the one the log shows;
- every probe the receipt names is in the log.

It then says, from the log alone:
- **What caused it.** The log records which state change caused each request. The verifier follows
  it back to the untrusted source and the first agent exposed. An operator's request has no such
  cause, and the receipt names no one.
- **How each revocation ended,** how long the credential may have worked after the request, and
  whether a probe saw it working in that time.
- **What is open or unproven elsewhere** in the session, listed apart from this incident.

A receipt is **valid** when every check holds. It is **complete** when, besides, every credential of
the incident was proven dead. One that expired, one that cannot be revoked, and one the broker did not
issue (a key file the agent read, a token printed by `gh auth token`) each leave it incomplete, and
the last two are listed for you to rotate.

Receipts written before the format became `sanitaire.receipt/v2` are refused, because a probe they
name may not have run.

**Read a receipt before you share it.** It carries the session's whole evidence log: file paths,
hosts, issue addresses and every decision. A log with a part cut out could not show that nothing
relevant is missing.

## Secrets the broker keeps

As few as possible, and only while revocation needs them. OpenBao revocations go by accessor, so the
broker keeps no OpenBao secret at all. A GitHub installation token can only be revoked with itself,
so it is kept, sealed with ChaCha20-Poly1305 under a key derived from the guard's key seed and bound
to its grant. It is erased once a probe sees the token dead. Otherwise it goes 24 hours after the
token expires, when an expired token is worth nothing to a thief, and never before one last probe if
its revocation was requested. It stays longer if a probe saw the token working after its expiry, or
if the broker does not run to erase it. It does whenever a session has something to revoke, and on
every `sanitaire broker verify`. The secrets of a gateway's callers are erased only by that gateway:
within an hour after those 24, or when it next starts. The grant files are mode 600 in a mode-700
directory. Sealing protects copies of the store, such as backups and sync, not a process that can
read the key seed. As with the guard's logs, the sandbox must keep agents out of the state
directory.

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
purpose: revoke slowly, never revoke, fail every probe, grant more than asked, refuse lookups, or have
every request answered by something in front of them. Nothing
here has run against GitHub itself. CI also runs it
against a real OpenBao dev server (`crates/broker/tests/openbao_live.rs`). That run sets up the
role and least-privilege broker token above and requires every revocation to be proven, OpenBao
to refuse the revoked tokens, and the receipt to verify.
