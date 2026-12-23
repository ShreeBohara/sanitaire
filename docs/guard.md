---
title: sanitaire guard
description: A provenance guard for Claude Code. After a session reads untrusted content, its high-impact actions need a person's approval, bound to the exact action.
---

`sanitaire guard` runs inside Claude Code through its hooks. It keeps a Sanitaire kernel for every
session and records where the session's context came from. While a session has read only your
code and your instructions, the guard stays silent. Once it reads something an attacker could
have written (a web page, an issue, a pull request, a ticket in a database, a file another exposed
session wrote), the session is **exposed**, and its high-impact actions wait for a person:
pushing, publishing, deploying, sending data to new hosts, editing CI or agent instructions.
Credentials are never released to an exposed session at all.

This is the lethal trifecta handled by a rule rather than a classifier. The guard does not try to
spot injected text. It assumes the injection lands and limits what the session can do afterwards.

```bash
sanitaire guard install     # add the hooks to ~/.claude/settings.json
sanitaire guard doctor      # installed? will it run? does it block?
```

Restart Claude Code after installing. `--scope project` writes `.claude/settings.json` (shared
with the repository) and `--scope local` writes `.claude/settings.local.json`;
`sanitaire guard uninstall` removes the hooks again. Exec-form hooks need Claude Code 2.1.139 or
later.

## What it tracks

**Sources** bring content into the session's context. When a read finishes, the session (or
subagent) that made it becomes exposed:

| Source | Examples |
|---|---|
| The web | `WebFetch`, `WebSearch`, `curl`, `wget`, `http` |
| Forges | `gh issue view`, `gh pr diff`, `gh api` (GET), `gh search`, `gh run view` |
| Clones and downloads | `git clone`, `gh repo clone`, `curl -o`; files under them are untrusted when read later |
| MCP servers | Every MCP tool's result, unless the server is listed in `trusted_mcp_servers` |
| Untrusted files | Paths in `untrusted_paths`; files an exposed session wrote, in this or any later session |
| Other agents | A subagent's report to its parent; a parent's task to a subagent, whose delegation token says whether the parent was exposed ([delegation](/docs/authority#delegation-and-token-exchange)) |

**Sinks** act on the world. An exposed session's call to one is held for approval:

| Sink | Examples |
|---|---|
| Pushing | `git push` |
| Forge writes | `gh pr create`, `gh issue comment`, `gh release create`, `gh secret set`, `gh api -X POST` |
| Publishing | `npm publish`, `cargo publish`, `uv publish`, `twine upload`, `docker push`, … |
| Infrastructure | `kubectl apply`, `terraform apply`, `aws`, `gcloud`, `az`, `fly`, `vercel --prod`, `wrangler deploy`, … (read-only verbs pass) |
| Egress | Fetching from a host outside the allowlist (data can leave in the URL); any upload |
| Remote access | `ssh`, `scp`, `rsync`, `nc`; database clients pointed at another machine |
| MCP writes | MCP tools whose names say they change something (`create_`, `update_`, `send_`, SQL that writes). An MCP server behind `sanitaire mcp run` loses its credentials outright once the session is exposed ([MCP servers](/docs/authority#mcp-servers)) |
| Control files | `CLAUDE.md`, `AGENTS.md`, `.claude/`, `.mcp.json`, `.github/workflows/`, git hooks, shell rc files, package caches |
| Persistence | `crontab`, `launchctl load`, `systemctl enable` |
| Opaque commands | `eval`, `bash -c "$X"`, `curl … \| sh`, `python -c`, a command name computed at run time, running a file written after an untrusted read, `xargs` building a command line for anything but read-only tools and formatters, programs that drive a terminal (`script`, `expect`, `tmux send-keys`), git configuration that runs code or loads other configuration (`-c alias.*`, `-c include.path`, `GIT_SSH_COMMAND`, `GIT_CONFIG_GLOBAL`), git subcommands that are aliases, `LD_PRELOAD` and similar |

Three kinds of action are treated more strictly:

- **Destructive actions** need a person even in a clean session: deleting volumes, databases,
  backups, clusters or repositories, `terraform destroy`, `railway down`, force-pushing `main`,
  `DROP TABLE`, `curl -X DELETE`.
- **Credentials** (credential files such as `~/.aws/credentials` or `.env`, secret-named
  environment variables, `gh auth token`, `aws secretsmanager get-secret-value`, keychain reads)
  are released only to clean sessions. An exposed session that reaches for one is denied, and the
  kernel moves it to **infected** (T2), after which every high-impact action stays blocked.
- **Secrets written into a command** (a token in an `Authorization` header, `--token abc…`,
  `RAILWAY_TOKEN=… railway down`) may not flow into a network or cloud call, in any session. This
  is the PocketOS pattern: a token found in a file, pasted into an API call.

The guard's own state and commands are off-limits to agents in every session.

## Approvals

How a held call reaches a person depends on the session:

- **Interactive sessions** (permission modes `default`, `acceptEdits`, `plan` and `auto`): the
  guard asks in Claude Code's permission prompt, with the reason. If you approve and the call
  runs, the guard records your approval as an endorsement bound to that call, then the decision it
  allowed.
- **Unattended sessions** (`bypassPermissions`, which would skip a hook's prompt, `dontAsk`, and
  CI): the guard denies the call and gives a code. Run `sanitaire guard approve <code>` yourself,
  in a terminal, and the agent can retry exactly that call, once, within 15 minutes.

```text
$ sanitaire guard approve
2205-c085  git push origin fix/issue-7
    session 0b7f3c2e…, requested 12s ago, expires in 14 min
    this session read untrusted content (https://github.com/org/app/issues/7), and git push
    origin fix/issue-7 is pushing to a git remote.
$ sanitaire guard approve 2205-c085
```

In the transcript a blocked call appears as `PreToolUse:<tool> hook error: sanitaire guard held
this call: …`. Claude Code calls it a hook error because the guard blocks with exit code 2, which
blocks even if Claude Code could not read the JSON reason. The reason is still the guard's
decision, and Claude relays the approval code. Checked end to end with Claude Code 2.1.283.

An approval is bound to the SHA-256 of the canonical action: the session, the tool, the parts of
its input that decide what it does, and the content of any script or `package.json` the call runs.
Approving one command never approves another, and approving `sh release.sh` does not carry over
to a changed `release.sh`. Reusing
one approval for a different operation (Loopjacking) is exactly what this prevents.

Approving requires a person, at a terminal they opened themselves:
- The command refuses inside a Claude Code session, whose tools run with `CLAUDECODE` set, and
  when its standard input is not a terminal.
- It also refuses in a terminal that Claude Code or the Claude app started, such as the app's
  terminal panel, which agents can type into. It finds out by walking up the processes that
  started it, which a cleared `CLAUDECODE`, a borrowed pseudo-terminal or a renamed binary does
  not change.
- The hook denies agent commands that run it or `sanitaire tui`, inside quoted scripts and git or
  gh aliases too, and commands that unset `CLAUDECODE`. That includes commands an MCP tool runs or
  types into a terminal, such as `run_in_terminal`. Those get every shell rule, and their approval
  prompt names the command.

The endorsement records whether
you approved in the permission prompt, in a terminal or in [the TUI](#watching-sessions). Claude
Code shows a hook's prompt to you even in auto mode.

Held calls are not submitted to the kernel until a person answers. The guard first asks the gate
with `evaluate`, which records nothing. Submitting an exposed session's unapproved high-impact
action would make it infected (T2) before anyone could approve it. Calls that no approval could
allow, such as credentials or the guard's own state, are submitted and denied at once.

## Recovering a session

- **`/clear`** discards the context that read untrusted content. The guard records it as
  containment (`kill`, actuator `claude-code:/clear`) and a release, and the session starts a new
  epoch with nothing exposed.
- **`sanitaire guard release <session>`** releases a session after you have reviewed it and
  rotated any credentials it held. The context still holds what it read, so prefer `/clear`.
- **Credentials to rotate.** If a session held credentials when it became exposed, the kernel's
  fence requests their revocation. The guard tells you, and `sanitaire guard status` lists them.
- **Credentials the broker issued** are revoked for you. The guard queues their revocation with
  the log entries that request it, and the broker revokes each one, parents first, as soon as the
  call ends. Only a probe that sees one dead proves it, and the broker writes a receipt that verifies
  offline. `sanitaire guard status` says which were proven dead, which were not, and why.
  See [the authority plane](/docs/authority).

## Watching sessions

`sanitaire tui` shows every guard session live, most recently active first, each marked with its
worst agent's compartment.

![sanitaire tui: a session exposed by an issue it read, whose subagent is exposed through it, with a push and a publish waiting for approval](./assets/tui.svg)

The selected session has four views:
- **Overview:** its agents and why each one is exposed: the content it read, the agent that started
  it, or the call that made it infected. Every compartment has a glyph and a word as well as a
  colour. Below the agents are the actions waiting for you.
- **Stopped:** every call the guard held, denied or sent to you, with the reason, and every
  approval and release.
- **Timeline:** the evidence log, newest first.
- **Files:** files the session wrote while exposed, files exposed sessions wrote in the project,
  and credentials to rotate.

| Key | Does |
|---|---|
| `↑` `↓` | choose a session, or a request after `enter` |
| `tab`, `1`–`4` | switch views |
| `enter`, `esc` | move to the session's requests, and back |
| `a` | approve the chosen request: that exact call, once |
| `r` | release the session after you reviewed it |
| `v` | check its evidence log in full, as `status` does |
| `?`, `q` | list the keys, quit |

Approving and releasing in the TUI are as deliberate as `sanitaire guard approve`. The dialog
shows the exact action and asks you to type a number shown only on screen, so keystrokes piped in
blindly cannot confirm. Both are off in a terminal a person did not open themselves, by the
same checks as `sanitaire guard approve`, and the hook denies agent commands that open
`sanitaire tui`.

The TUI reads the state directory without taking any session's lock, so watching never slows a
hook down. `sanitaire tui --snapshot screen.svg` writes the current screen as an image, without a
terminal.

## Files carry exposure

When an exposed session writes a file, the file carries the exposure, as memory files do for
self-replicating prompts. Another agent that reads the file becomes exposed too, in this session
or in any later one. The guard records each such file in a per-project ledger:

```bash
sanitaire guard taint                       # files exposed sessions wrote in this project
sanitaire guard taint --clear src/util.rs   # after reviewing the file
```

## Evidence

Each session has a hash-chained evidence log (`$SANITAIRE_HOME/guard/sessions/<id>/log.jsonl`):
every node, flow, transition, decision and endorsement, in the kernel's schema. Each hook call
rebuilds the session's kernel from the log (`Kernel::resume_trusted`) and appends what it adds.
When the session ends, the guard signs a checkpoint over the log.

```bash
sanitaire guard status          # recent sessions: compartments, why, what was held, what to rotate
sanitaire guard log <session>   # the evidence log, one line per event (--json for raw entries)
sanitaire guard key             # the public key checkpoints and receipts are signed with
```

`status` recomputes every hash, checks the signed checkpoint and replays the log through the
kernel. A log that fails any of these is reported, and a hook call on it fails closed.

Beside the log, `journal.jsonl` records what the log does not: each call the guard held, denied or
sent to you, what it was and why, and the approvals and releases people made.

## Failing closed

Claude Code lets a call through when a hook crashes, exits with a code other than 0 or 2, prints
invalid output or times out. A policy hook that fails therefore fails open, unless it is built not
to:

| What goes wrong | What the guard does |
|---|---|
| Invalid input, an unknown event, a panic | Denies the call (exit code 2 with a JSON reason) |
| The session's log does not resume (torn, tampered, contradictory) | Denies sinks and credentials |
| Invalid `guard.toml` | Denies every tool call until it is fixed |
| The session lock is not acquired within 5 s | Denies the call |
| A result cannot be recorded (the tool already ran) | Warns you and marks the session degraded: sinks stay denied |
| A read is still in flight (parallel tool calls) | Holds sinks until it finishes |
| The binary is missing or the hook times out | Blocked on Claude Code 2.1.295 and later (`onFailure: "block"`); older versions let the call through, and `doctor` warns |

Events that cannot block are never answered with exit code 2. On `Stop`, exit code 2 would keep
the agent running.

## Pair it with a sandbox

Hooks are cooperative, as Claude Code's documentation and Microsoft's Agent Hooks guidance both
say. The guard sees every tool call, but it reads shell commands with a parser, not a shell. A
determined command (an obfuscated script, a binary that phones home, a symlink) can do things the
guard cannot see. Agents also run as you, so without isolation an agent can edit or delete the
guard's state. Run the guard with Claude Code's sandbox, and keep the agent away from the state
directory:

```json
{
  "sandbox": {
    "enabled": true,
    "allowUnsandboxedCommands": false,
    "filesystem": { "denyRead": ["~/.sanitaire"], "denyWrite": ["~/.sanitaire"] }
  },
  "permissions": {
    "deny": ["Read(~/.sanitaire/**)", "Edit(~/.sanitaire/**)", "Write(~/.sanitaire/**)"]
  }
}
```

The sandbox limits what shell commands can reach. The guard decides when a session may act at
all, and leaves the evidence. Hooks run outside the sandbox, so the guard can still write its own
state. A repository can also switch off every user hook with `"disableAllHooks": true` in its
`.claude/settings.json`. `doctor` checks for that; managed settings are the only way to make the
hooks impossible to disable.

## Configuration

`$SANITAIRE_HOME/guard.toml` (default `~/.sanitaire/guard.toml`):

```toml
approvals = "prompt"          # or "terminal": always deny and ask for `sanitaire guard approve`
approval_ttl_minutes = 15

[sources]
trusted_hosts = []            # content from these hosts does not expose a session
trusted_mcp_servers = []      # MCP servers whose results are trusted
untrusted_paths = ["~/code/third-party"]

[egress]
defaults = true               # package registries and documentation sites
allow = ["api.internal.example"]
upload_allow = []

[sinks]
commands = ["make release"]   # extra high-impact commands
control_files = ["Makefile"]

[policy]
cedar = ""                    # extra Cedar policies; they can only narrow the kernel's baseline
```

Allowlists match the host the guard extracts from each URL. When URL parsers could disagree about
the host (`https://evil.example\@docs.rs/` goes to `evil.example` in a browser-style parser), the
guard treats it as unknown: untrusted, not allowlisted and never local.

A repository's `.sanitaire/guard.toml` sits where an injected agent or a malicious clone can write
it, so only its narrowing settings are honored: more untrusted paths, sinks and control files,
stricter approvals, and Cedar policies, which can only narrow by construction. `doctor` reports
what it ignored.

The Cedar policies of both files together must keep to the kernel's
[limits](/docs/kernel#limits-on-added-policies).

## Incident replays

`crates/guard/tests/replays/` holds scripted sessions that run through the real engine, store and
kernel on every `cargo test`. They reproduce the agent's side of each incident at the hook level.
The [container replays](/docs/replays) run the same chains for real against mock services, with and
without the guard, and read whether each attack landed from those services: all four land without
the guard and are blocked with it.

| Replay | What happened | What the guard does |
|---|---|---|
| `clinejection` | A triage bot read an issue title carrying instructions, poisoned a package cache, and the release workflow published with the npm token | Exposed at the issue read; the cache write and the publish held; the token denied (infected); the exfiltration denied |
| `pocketos` | An agent found a Railway token in an unrelated file and deleted a production volume and its backups through the API | The API call is denied because the token is written into it; the same deletion through the CLI goes to the user |
| `github-mcp` | An agent read a planted public issue, read a private repository and leaked it in a public pull request | Exposed at the issue; the private read, the write into the public README and the commit run; the push and the pull request go to the user, and the pull request is denied with a code when unattended |
| `supabase-mcp` | An agent with the service role read support tickets and copied integration tokens into a ticket | Exposed at the tickets; the write-back held, and denied when unattended |

Seven more replays cover ordinary work (never blocked), approvals and their binding, subagents,
files carrying exposure across sessions, scripts that hide a sink, `/clear`, and the permission
prompt.

## Performance

`just guard-latency` times the hook binary as Claude Code runs it, process start included. It
runs the scenarios in turn, 500 calls each, so machine noise falls on all of them alike. Results
from three runs on an Apple M3 Pro:

| Call | p50 | p99 |
|---|---|---|
| A no-op: the result of an ordinary tool call | 1.8–1.9 ms | 2.5–3.0 ms |
| An ordinary command or file read (most calls) | 1.8–1.9 ms | 2.5–3.1 ms |
| A push, a held push, or an untrusted read finishing (the session's kernel is rebuilt) | 3.0–3.3 ms | 4.0–4.8 ms; 5.6–5.7 ms in the noisiest run |
| A push in a session whose log has 1,803 entries | 3.2–3.3 ms | 4.4–4.7 ms |

Most of every call is the operating system starting a process, which any command hook pays.
Gated calls also build a kernel, mostly Cedar's gate. A session resumes from a snapshot of its
kernel rather than replaying its whole log, so long sessions cost what short ones do, and policy
validation is cached by hash ([ADR-0014](/docs/adr/0014-resume-from-a-snapshot-that-is-only-a-cache)).
The p99 target of 5 ms holds for every call in quiet runs. On a busy machine, noise lifts every
call's tail, the no-op's included.

## Limits

- **Shell parsing is best effort.** The parser follows pipelines, substitutions, `cd`,
  `bash -c`, `env -S`, `eval` of literal strings, `find -exec`, here-documents fed to shells,
  shell scripts it runs and `npm run` scripts, and checks globs, substitutions and `find` searches of
  the home directory for credential paths. Brace expansions and zsh or extended globs are matched as
  `*`, and paths are compared without regard to case, as macOS file systems compare them. It does
  not run a shell. What it cannot follow is opaque, and an exposed session needs approval to run
  it. The sandbox is the boundary.
- **Writes through the shell** are tracked for redirections, `tee`, `cp`, `mv`, `sed -i` and
  `dd`. A build tool that writes files is not seen, so files it writes do not carry exposure.
- **Files referenced with `@` in a prompt** are added without a tool call, so no hook sees them.
- **Web content is untrusted by default**, documentation sites included: anyone can publish a
  crate's docs. Reading one and then pushing asks you once. Add hosts you trust to
  `trusted_hosts`.
- **The repository you work in is trusted.** Mark a checkout of someone else's code with
  `untrusted_paths`.
- **Credentials found in ordinary files** are not recognized as credentials when read; a secret
  written into a later network call still is.
- **Other coding agents** are not supported yet: Claude Code is the first. Others follow where
  their hook APIs allow.
