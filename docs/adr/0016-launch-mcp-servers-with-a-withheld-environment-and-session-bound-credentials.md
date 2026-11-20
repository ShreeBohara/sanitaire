---
title: "ADR-0016: Launch MCP servers with a withheld environment and session-bound credentials"
description: The launcher starts each MCP server with only an allowlisted environment and broker credentials issued for the confirmed session, refuses its calls once the session is fenced, and restarts it with fresh credentials when the session is clean again.
---

**Status:** accepted · 2026-11-19

## Context
A stdio MCP server is third-party code that Claude Code starts with its own environment. Servers
read their credentials from that environment at startup. The usual setup is a long-lived personal
access token in `.mcp.json` or the shell, and the GitHub MCP leak showed what it costs: a server
that can read an attacker's issue and write a private repository acts on both.

We probed Claude Code 2.1.283 with a server that logs what it is given, and a hook that logs
when it runs:
- **The server gets the whole parent environment.** In our run that was 81 variables, including
  tokens belonging to the process that started Claude Code. The server needs a handful of them.
- **Servers and hooks are direct children of the Claude process.** `CLAUDE_CODE_SESSION_ID` is set in
  the server's environment.
- **Servers start before `SessionStart`, and `SessionStart` does not wait for them.** A server
  holding its `initialize` answer for six seconds saw the hook fire 1.7 s after it started, and
  Claude Code waited for the answer.
- **`tools/call` carries `_meta["claudecode/toolUseId"]`.**
- **`notifications/tools/list_changed` was not followed by a new `tools/list`**, so a server cannot
  count on changing the tool list mid-session.

## Decision
- **A launcher in front of every credentialed server.** `sanitaire mcp run [--credential NAME=VAR]…
  [--env VAR[=VALUE]]… -- COMMAND ARGS` is the server Claude Code starts. It starts the real server
  as its child and relays MCP messages between them.
- **Withhold the environment.** The child gets an allowlist: the search path, home, user, shell,
  locale, terminal, temporary directories, operating-system essentials, and CA bundle paths.
  `--env` adds variables by name, or sets them to a value. Everything else is withheld, and the
  names (never the values) of what was withheld are logged to standard error.
- **Two sources must agree on the session.** `CLAUDE_CODE_SESSION_ID` comes from the launcher's
  environment. The guard's `SessionStart` hook records which session the Claude process that started
  it is running. The launcher holds the client's `initialize` until the record for its parent
  process names the same session, for up to ten seconds. It then issues each credential through
  the session's gate and starts the child with it. If they never agree, the child starts without
  broker credentials and its calls are refused, with the reason. A configuration file that sets a
  different session id cannot place credentials outside the session that is running.
- **Gate every message, not the tool list.** Every client message except the session's plumbing
  goes through the gate, whatever its method: `resources/read` can use a credential as surely as
  `tools/call`. The plumbing is the handshake, `ping`, cancellation, roots changing and
  `tools/list`. Lines that are not one JSON-RPC message (batches, which MCP no longer has, and
  anything unparseable) are refused rather than relayed. The gate reads the session's record, and if
  any agent in the session is exposed, infected or quarantined, the message is not relayed. The
  launcher revokes the server's grants through the broker unless the fence already did. It answers
  a refused call with `isError` and any other refused request with a JSON-RPC error giving the
  reason; a refused notification simply does not arrive. The broker's revocation covers a subagent
  that was exposed while the main agent, which holds the server's credentials, was not. Every two
  seconds, by the clock rather than when traffic pauses, the launcher also checks the session the
  Claude process is running now. A server nobody is using loses its credentials as soon as that
  session is fenced, as soon as Claude Code has moved on from the session they were issued for, or
  if the session's record cannot be read.
- **Fresh credentials for a clean session, through a restart nobody sees.** When the session was
  released, or Claude Code moved on to another session (after `/clear`), the next call revokes
  whatever the server still holds and issues credentials for the session now running. The launcher
  then restarts the child with them and replays the MCP handshake, so the client keeps talking to
  one server. A grant an operator revoked while the session stayed clean is not reissued.
- **Agents may not run the launcher, or the hook.** A child that prints its environment would hand
  the credential to the model. So the guard denies agent commands that run `sanitaire mcp run`
  under the guard's name, from any path, or with `--credential` under any name. It also denies
  agents `sanitaire guard hook`: fed a forged event, the hook would rewrite which session Claude is
  running, or reset an exposed session as if `/clear` had happened.

## Consequences
- **The credential's life follows the session's cleanliness.** In the GitHub MCP leak pattern,
  reading the issue exposes the session, and the server's write token is revoked, with proof, before
  the call that would exfiltrate the repository.
- **Utility drops after an untrusted read.** A credentialed server refuses calls until the session is
  released. Handing an exposed session a narrower credential instead is typed declassification, a
  later milestone.
- **A server can still leak what it is given.** A server whose tools run commands can print its own
  environment. Give credentials only to servers that do not.
- **Startup waits for `SessionStart`**, usually one to two seconds.
- **The record is only as strong as the guard's command check.** Hooks Claude runs write it, and
  agents are denied the command that could write it. An agent that `exec`s a renamed copy found on
  the search path could still forge it. The sandbox, which keeps agents out of the state directory,
  is the boundary, as for approvals (ADR-0013).
- **Windows has no parent-process lookup in the standard library**, so the launcher cannot confirm the
  session there. It still withholds the environment, but starts servers without broker credentials.
