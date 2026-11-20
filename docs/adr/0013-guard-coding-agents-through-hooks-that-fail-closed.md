---
title: "ADR-0013: Guard coding agents through hooks that fail closed"
description: sanitaire guard answers Claude Code's hooks from a per-session kernel rebuilt from its evidence log, holds approvable actions instead of submitting them, and binds approvals to the action's hash.
---

**Status:** accepted · 2026-11-15 · the snapshot alternative is revisited in
[ADR-0014](/docs/adr/0014-resume-from-a-snapshot-that-is-only-a-cache)

## Context
Claude Code runs a command for each hook event and reads its exit code and output. Three facts
shape a policy hook built on that:
- **Failures let calls through.** A hook that crashes, exits with a code other than 0 or 2, prints
  invalid JSON or times out is a non-blocking error, and the call proceeds. Since 2.1.295 a hook
  can set `onFailure: "block"`; earlier versions have no such setting.
- **Every call is a new process.** Nothing survives between hook calls unless it is written down,
  and parallel tool calls fire hooks concurrently.
- **Hooks are cooperative.** The agent runs as the user. A hook sees what a tool call says it
  does, not what a shell command will actually do.

The kernel's semantics add a fourth. An exposed subject's denied high-sensitivity action moves it
to infected (T2), and an infected subject is denied every high-sensitivity sink, approvals
included. Submitting an exposed session's `git push` and then asking a person would infect the
session before the person could answer.

## Decision
- **Command hooks in exec form that exit only with 0 or 2.** A denial is JSON on standard output
  *and* exit code 2, so it blocks even if Claude Code cannot read the JSON. Every failure the guard
  can catch, panics included, denies on `PreToolUse`. Events that cannot block are never answered
  with 2: on `Stop`, exit code 2 keeps the agent running. `PreToolUse` sets `onFailure: "block"`,
  which older versions ignore.
- **The evidence log is the session's state.** Each call locks the session, rebuilds its kernel
  from the log, applies the call and appends the new entries. `Kernel::resume` replays a verified
  log (event sourcing). The guard uses `Kernel::resume_trusted`, which checks sequence numbers and
  hash links but does not recompute every hash: recomputing dominates the cost of a long log.
  `sanitaire guard status` runs the full check, the signed checkpoint and a replay. A small
  `session.json` holds bookkeeping the kernel does not need (pending reads, approval requests,
  which subagent is which).
- **Ask before deciding.** For each sink the guard calls `Kernel::evaluate`, which records nothing.
  If the gate denies but would allow the call once its authority-bearing arguments were endorsed,
  the call is *held*: a person is asked, and nothing is submitted. Calls no approval could allow
  (credentials, the guard's own state) are submitted at once, so T2 marks a session that reaches
  for them.
- **Approvals are endorsements bound to the action's hash.** The hash covers the session, the tool,
  the input fields that decide what the call does, and the digests of the scripts and manifests the
  classification read. A granted approval is recorded as an
  `endorsement_granted` event per held sink, with a short expiry, and the guard claims it once.
  Interactive sessions are asked in Claude Code's permission prompt. Unattended ones get a code
  for `sanitaire guard approve`, which refuses to run inside a Claude Code session or without a
  terminal. An escalation is allowed only for a sink the approval covered.
- **Only the user's configuration widens.** The project's `.sanitaire/guard.toml` lives in the
  workspace, where an injected agent or a malicious clone can write it, so only its narrowing
  settings apply. The guard's own rules (agents never touch its state; destructive actions need a
  person even in a clean session) are Cedar policies beside the baseline, so they can only narrow
  it.
- **No fsync.** On macOS `fsync` is `F_FULLFSYNC`, which costs milliseconds on every hook call.
  Writes are single `write` calls or atomic renames. A power failure can lose the newest entries
  or tear the last line, and a torn log fails closed.

## Consequences
- Ordinary tool calls take about 2 ms (p99 under 3.5 ms), most of it process start. Calls that
  rebuild the kernel take about 4.3 ms (p99 5.1–5.8 ms). Each call replays the log, so a session
  with 1,800 entries takes about 9 ms. A snapshot would make that constant-time, at the price of a
  second format to keep consistent with the log.
- Approvals never infect a session, and a held call leaves no trace in the evidence log until a
  person answers. The guard's journal records held calls; the log records only what was submitted.
- The guard narrows, never widens: it never answers `allow`, so Claude Code's own permission rules
  still apply to every call it does not block.
- Without a sandbox, an agent can delete the session's state and start clean, and a determined
  shell command can do what the parser cannot see. The guard documents both and checks for the
  sandbox in `doctor`.

## Alternatives considered
- **An HTTP hook and a resident daemon.** Sub-millisecond answers and no rebuilding. But a daemon
  that is not running fails open on Claude Code before 2.1.295. A local endpoint is also reachable
  by the agent, so self-approval would need authentication the agent cannot read, and the agent
  can read the user's environment and files. Worth revisiting behind the sandbox.
- **A snapshot of the kernel's internals.** Faster resumes, but it couples a file format to the
  graph's internal layout, and a crash between writing the snapshot and the log leaves two
  disagreeing records. Event sourcing keeps one record of the truth.
- **Deny instead of hold.** Simpler, but with T2 the first denied push would make every later
  approval impossible: the session would need a release for routine work such as reading an
  issue and pushing the fix.
