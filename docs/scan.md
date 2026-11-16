---
title: sanitaire scan
description: Static attack-path analysis for AI agents in CI and in developer workspaces.
---

`sanitaire scan` reads a repository and reports paths from untrusted input to authority. It
targets the configurations behind this year's agent incidents:
- an issue title that steered a triage bot into poisoning the Actions cache of a publishing
  workflow (Clinejection);
- a bot's comment that a privileged agent workflow obeyed (Google ADK);
- credentials that "don't ask again" saved into a committed settings file (Apiiro).

```bash
sanitaire scan .                                   # text report
sanitaire scan . --format sarif --output scan.sarif  # for GitHub code scanning
sanitaire scan . --format json                     # findings plus a merged attack graph
```

| Option | Meaning |
|---|---|
| `--format text\|json\|sarif` | Output format (default `text`) |
| `--output FILE` | Write the report to a file instead of standard output |
| `--fail-on LEVEL` | Exit with status 1 if any finding is at least `low`, `medium`, `high` (default) or `critical`; `none` never fails |
| `--exclude PREFIX` | Leave out a path prefix, relative to the repository (repeatable) |

This repository scans itself on every push (the `scan` job in `ci.yml`) and uploads the SARIF
report to code scanning. A packaged GitHub Action and a pre-commit hook will follow once release
binaries are published.

## Rules

| Rule | Severity | Finds | Based on |
|---|---|---|---|
| SAN101 `agent-on-untrusted-trigger` | medium | An agent on an event any GitHub user can cause (`issues`, `issue_comment`, `discussion`, `discussion_comment`, `pull_request_target`, `workflow_run`) | Clinejection |
| SAN102 `untrusted-text-in-agent-prompt` | high | Attacker-controlled event text (titles, bodies, comments, branch names) interpolated into an agent's prompt or command line, directly or through an environment variable | Clinejection |
| SAN103 `exposed-agent-with-authority` | high, critical with a shell | Secrets or a write-scoped `GITHUB_TOKEN` within reach of an exposed agent | Claude Code Action secret exfiltration, Google ADK |
| SAN104 `exposed-agent-with-shell` | high (medium if limited) | `Bash`, `--dangerously-skip-permissions`, `--yolo` and similar for an exposed agent | Clinejection |
| SAN105 `cache-poisoning-path` | critical | An exposed agent with a shell, in the default branch's cache scope, while a workflow holding secrets restores caches | Clinejection |
| SAN106 `agent-to-agent-escalation` | critical | A privileged agent that obeys comments from trusted accounts, plus an exposed agent that can comment as one | Google ADK |
| SAN107 `long-lived-publish-token` | medium | Package publishing with a long-lived registry token instead of OIDC trusted publishing | Clinejection |
| SAN201 `claude-local-settings-committed` | medium | `.claude/settings.local.json` under version control | Apiiro |
| SAN202 `secret-in-agent-config` | critical | Plaintext credentials in Claude Code settings or MCP configurations | Apiiro, infostealer reports |
| SAN203 `permission-bypass` | medium | `bypassPermissions`, `Bash(*)`, `--dangerously-skip-permissions`, `--yolo` in settings, scripts or unattended CI agents | Agents deleting home directories in YOLO mode |
| SAN204 `unpinned-mcp-server` | low | MCP servers launched from packages or images without a pinned version | Supply-chain compromises of CI tools |

## How paths are built

- **Exposure.** An agent is exposed when its workflow runs on an untrusted event and its job is not
  gated on `github.event.comment.author_association`. Agents are recognized by action
  (`anthropics/claude-code-action`, `openai/codex-action`, `google-github-actions/run-gemini-cli`,
  `actions/ai-inference` and others) and by non-interactive CLI calls (`claude -p`, `codex exec`,
  `gemini -p`, `aider`, `opencode run`, ...).
- **Authority in reach.** The agent's own step always sees its inputs and environment. With a shell
  it sees every secret of its job, because code on the runner can read the runner's memory.
  Model-provider keys are reported separately from authority: leaking one costs money but grants
  nothing over the repository.
- **Cache scope.** Untrusted events run in the default branch's context, so code they run can write
  cache entries that scheduled and release workflows restore.
- **Agent-to-agent.** Events created with `GITHUB_TOKEN` never start workflows, so an agent can only
  trigger another workflow by commenting with a personal access token or an app token. The scanner
  pairs such agents with privileged agents that obey comments.

Every finding carries its path in the kernel's vocabulary (`feed://`, `agent://`, `ci_cache://`,
`credential://`), plus the authority reachable at the end of it. The JSON report merges every path
into one attack graph. SARIF output renders each path as a code flow, so GitHub can show the steps.

## Limits

- The analysis is syntactic. It does not expand reusable workflows, composite actions or matrix
  values, and it cannot see an organization's default token permissions (it reports an unset
  `permissions:` block as possibly writable).
- An agent that becomes exposed only at runtime is invisible statically: for example, one triggered
  by `push` that reads issues through a tool. That is what [`sanitaire guard`](/docs/guard) covers.
- It is not a general secret scanner or Actions linter. Run gitleaks and zizmor too (this
  repository does); they cover template injection, unpinned actions and leaked secrets everywhere.
