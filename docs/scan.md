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
sanitaire scan .
sanitaire scan . --format sarif --output scan.sarif
sanitaire scan . --format json
```

The first prints a text report. The second writes SARIF for GitHub code scanning. The third prints the
findings plus a merged attack graph.

| Option | Meaning |
|---|---|
| `--format text\|json\|sarif` | Output format (default `text`) |
| `--output FILE` | Write the report to a file instead of standard output |
| `--fail-on LEVEL` | Exit with status 1 if any finding is at least `low`, `medium`, `high` (default) or `critical`; `none` never fails |
| `--exclude PREFIX` | Leave out a path prefix, relative to the repository (repeatable) |

The exit status is 0 only if nothing at or above `--fail-on` was found and every file could be
analyzed. A file that could not be analyzed fails the scan at every level but `none`.

This repository scans itself on every push (the `scan` job in `ci.yml`) and uploads the SARIF
report to code scanning. A packaged GitHub Action and a pre-commit hook will follow once release
binaries are published.

## Rules

| Rule | Severity | Finds | Based on |
|---|---|---|---|
| SAN101 `agent-on-untrusted-trigger` | medium | An agent on an event any GitHub user can cause (`issues`, `issue_comment`, `discussion`, `discussion_comment`, `pull_request_target`, `pull_request_review`, `pull_request_review_comment`, `workflow_run`), with no gate that stops them | Clinejection |
| SAN102 `untrusted-text-in-agent-prompt` | high | Attacker-controlled event text (titles, bodies, comments, branch names) interpolated into an agent's prompt or command line, directly or through an environment variable | Clinejection |
| SAN103 `exposed-agent-with-authority` | high, critical with a shell | Secrets or a write-scoped `GITHUB_TOKEN` within reach of an exposed agent | Claude Code Action secret exfiltration, Google ADK |
| SAN104 `exposed-agent-with-shell` | high (medium if limited) | `Bash`, `--dangerously-skip-permissions`, `--yolo` and similar for an exposed agent. Commands that only read or label, such as `gh issue view`, do not count | Clinejection |
| SAN105 `cache-poisoning-path` | critical (high if the shell is limited) | An exposed agent with a shell, in the default branch's cache scope, while a workflow holding secrets restores caches | Clinejection |
| SAN106 `agent-to-agent-escalation` | critical | A privileged agent that obeys comments or labels from trusted accounts, plus an exposed agent that can write them as one | Google ADK |
| SAN107 `long-lived-publish-token` | medium | Package publishing with a long-lived registry token instead of OIDC trusted publishing | Clinejection |
| SAN201 `claude-local-settings-committed` | medium | `.claude/settings.local.json` under version control | Apiiro |
| SAN202 `secret-in-agent-config` | critical | Plaintext credentials in Claude Code settings or MCP configurations | Apiiro, infostealer reports |
| SAN203 `permission-bypass` | medium | `bypassPermissions`, `Bash(*)`, `--dangerously-skip-permissions`, `--yolo` in settings, scripts or unattended CI agents | Agents deleting home directories in YOLO mode |
| SAN204 `unpinned-mcp-server` | low | MCP servers launched from packages or images without a pinned version | Supply-chain compromises of CI tools |
| SAN301 `file-not-analyzed` | high, fails at every level | A workflow, agent setting, MCP configuration or suppression file that could not be read or parsed | A clean result must mean the files were read |

## How paths are built

- **Agents.** An agent is recognized by its action (`anthropics/claude-code-action`,
  `openai/codex-action`, `google-github-actions/run-gemini-cli`, `actions/ai-inference` and others,
  forks included), by the command that starts it (`claude -p`, `codex exec`, `gemini -p`,
  `copilot -p`, `aider`, `opencode run` and others), or by the agent library a script imports.
  Commands are read as a shell reads them, so the spelling does not matter:
  - package runners (`npx`, `bunx`, `pnpm dlx`, `yarn dlx`, `uvx`), a path to the program, and
    wrappers such as `timeout`, `env`, `sudo`, `docker run` and `bash -c`;
  - continued lines, quotes, here-documents, substitutions and variables the workflow sets;
  - commands handed to another action, such as one that retries or connects over SSH, in an input
    whose name says so (`command`, `script`, `runCmd`).

  As a cross-check, each line that would start one of the best-known agents counts too, unless the
  line plainly holds text, such as an `echo` or a commit message.
- **Scripts.** A step is followed into the repository's own files: shell, Python and JavaScript
  scripts and what they import, `package.json` scripts, Makefiles, justfiles, local actions and
  local reusable workflows, with matrix values filled in. A step that runs something the scanner
  can tell it did not follow gets a `not followed` note.
- **Scripts a step writes.** A line that starts an agent also counts in text that goes to a file
  (`>`, `>>`, `tee`), if anything after it in the job could run that file. It does not count in a
  document, such as a `.md` or `.json` file, unless a later command that names the file could run it.
- **Exposure.** An agent is exposed when its workflow runs on an untrusted event and no gate stops
  an account without write access. The gates it recognizes, in the `if:` of the job, the step or a
  calling workflow:
  - a label: `types: [labeled]`, best with `github.event.label.name == 'run-agent'`. A label that
    an issue template applies is no gate, since anyone can open an issue with it. Neither is
    `contains(github.event.issue.labels.*.name, …)` on events that anyone can cause later. If a
    template cannot be read, no label counts as a gate on issues and discussions;
  - `author_association` of whoever caused the event, compared with `OWNER`, `MEMBER` or
    `COLLABORATOR`;
  - a named `github.actor` that is not a bot, and pull requests from the repository itself.

  A job that `needs` a gated job is gated too, since it is skipped with it. That does not hold if its
  own `if:` uses `always()`, `failure()` or `cancelled()`.

  Any other condition counts as no gate. So does an `if:` with anything outside its `${{ }}`, even a
  space or the line break that ends a `|` block: GitHub treats it as text, and text is true.

  Three actions check for themselves who started them, and count as gated on the events they check:
  - `anthropics/claude-code-action`
    [refuses accounts without write access](https://github.com/anthropics/claude-code-action/blob/main/docs/security.md)
    on issues, pull requests, comments and reviews. `allowed_non_write_users` and `allowed_bots` open
    it;
  - `openai/codex-action` does the same, also on discussions. `allow-users`, `allow-bots` and
    `allow-bot-users` open it;
  - `anomalyco/opencode/github`, also known as `sst/opencode/github`, does so on issues and comments.
    The check was read in version 1 of OpenCode. No GitHub command was found in version 2.

  None of them counts as gated on `workflow_run`. Copies of these actions and Anthropic's base action
  are not counted, and neither are checks that other actions make.

  An agent that only someone with write access can start is no finding here, but the report has a note
  that it runs, since outsiders may have written what it reads. The note does not change the exit
  status.
- **Authority in reach.** The agent's own step always sees its inputs and environment, including
  tokens that earlier steps made, such as a GitHub App's. With a shell
  it sees every secret of its job, because code on the runner can read the runner's memory.
  An agent limited to commands that only read or label is treated as having no shell.
  An agent can read files without a shell. If it can also send something out, with a web tool, a
  command that posts, or an answer that becomes a comment, then the secrets count that earlier steps
  of its job may have left in a file or in `$GITHUB_ENV`. An action that gets a secret counts as
  leaving it, except for a few kinds that only use it, such as ones that send notifications.
  `gh api` counts as reading only when one exact address is allowed, because it can also write.
  Model-provider keys are reported separately from authority: leaking one costs money but grants
  nothing over the repository.
  Some actions let their agent run commands without being told to: `run-gemini-cli` always passes
  `--yolo`, and `openai/codex-action` allows commands in a sandbox.
- **Cache scope.** Untrusted events run in the default branch's context, so code they run can write
  cache entries that scheduled and release workflows restore.
- **Agent-to-agent.** Events created with `GITHUB_TOKEN` never start workflows, so an agent can only
  trigger another workflow by commenting or labeling with a personal access token or an app token.
  The scanner pairs such agents with privileged agents that obey comments or labels.

SAN101 to SAN106 carry their path in the kernel's vocabulary (`feed://`, `agent://`,
`ci_cache://`, `credential://`), plus the authority reachable at the end of it. The other rules are
about one place, not a path, and carry only its location. The JSON report merges every path into one
attack graph. SARIF output renders each path as a code flow, so GitHub can show the steps.

## Files that could not be analyzed

A file the scanner could not analyze is a SAN301 finding, never a pass:
- the text report ends with `INCOMPLETE`, and the exit status is 1 unless `--fail-on none`;
- the JSON report lists it under `errors`;
- the SARIF report has a result, an error under `toolExecutionNotifications`, and
  `executionSuccessful: false`.

A script that ends inside a quote, a here-document or a `${` counts as not analyzed too. The scanner
may have taken commands for text.

A scan also has a limit on its total work, so that a hostile repository cannot keep it busy: about a
minute on a laptop. A repository that reaches it gets a SAN301 finding, because part of what its
workflows run was left out. A very large honest one, with hundreds of workflows that run large
scripts, can reach it too. `--exclude` leaves workflows out, and what is left out is not checked.

Accepting a SAN301 finding, as described below, takes it out of the exit status. The report still
says `INCOMPLETE`, and SARIF still says `executionSuccessful: false`.

Credentials in such a file are still found, because they are searched for in its text. JSON with
comments and trailing commas, which VS Code and others accept, is read like any other. A symbolic
link that leaves the repository is not read, and is reported the same way.

Notes are weaker. They name scripts a step runs that the scanner did not follow. They do not change
the exit status, because most workflows run some program that is not in the repository. Read them
before you trust a clean result.

## Accepting a finding

Write it in `.sanitaire-scan.yml` at the root of the repository:

```yaml
suppress:
  - rule: SAN101
    file: .github/workflows/triage.yml
    reason: It only adds labels, with a read-only token and no secrets.
```

- `reason` is required. An entry without one is not applied, and the file becomes a SAN301 finding.
- `contains` is optional: text the finding's message must contain, to accept one of several. Without
  it, an entry also covers findings of that rule that appear in the file later.
- A suppressed finding no longer affects the exit status. It stays in every format with its reason,
  and has its own count. In SARIF it carries a `suppressions` entry.
- An entry that matches nothing gets a note, so that it can be removed.

Google's example `gemini-dispatch.yml` is a finding you may want to accept. It also starts on new
issues, which anyone can open. If you use it as it is and accept that, name the caller, where the
findings are reported:

```yaml
suppress:
  - rule: SAN101
    file: .github/workflows/gemini-dispatch.yml
    reason: Triage of new issues is meant to run for everyone.
  - rule: SAN103
    file: .github/workflows/gemini-dispatch.yml
    reason: We accept what its token can do to issues and pull requests.
```

Whoever can change this file can silence the scanner. Review changes to it like changes to a
workflow.

## Limits

A clean result means that no rule matched in what was read. It does not mean the repository is safe.

What it does not see:
- **Whose text an agent obeys.** A gate decides who starts the agent, not what the agent reads.
  Behind a label gate, an outsider's issue in the prompt can still steer it. The scanner reports
  event text in the prompt of a gated agent as SAN102 at medium. It cannot tell when the agent
  fetches the text itself.
- **Other repositories.** A reusable workflow elsewhere gets a note. An action elsewhere does not,
  unless it is a known agent, is given a command, or takes a prompt and a model key.
- **Values set at run time.** A command built from a step's output, `GITHUB_ENV`, a download or a
  file written earlier in the job is not followed. Where the command itself shows this, it gets a
  note. If a step gives a variable another value through `GITHUB_ENV`, the value in the workflow is
  still the one that is read.
- **Some ways to start a program.** An agent started in one of these ways is missed, often without a
  note:
  - by Python code that calls it through a library or in a way the scanner does not know;
  - by the entrypoint or command of a Docker image, or through `docker compose`;
  - by its name, from a directory that `GITHUB_PATH` or `PATH` adds;
  - by a custom `shell:`;
  - by `npm-run-all`, Make's `$(shell …)`, a `gh alias`, or text piped into `ssh` or a container;
  - by a script of the repository that a step edits first, such as with `sed -i`;
  - from a script that another step writes, if the script starts the agent through `npx`, a variable
    or a function, or splits its command over several lines. The same if the step that runs it names
    it through a variable, or gives it to a program that reads commands from a file, such as
    `parallel`;
  - from text in an exported variable that another program runs. A Node or Python program gets a
    note.
- **A secret that takes a detour before it lands in a file.** If a step passes it through a shell
  function, `read`, or `exec > file`, the scanner may not see that the file holds it.
- **Some local files.** Taskfiles and other task runners get a note, and so do `go run` and
  `cargo run`. Another program in a compiled language gets none, and a file over 4 MiB is not read.
  Scripts and workflows that grow too large, or call each other too deeply, are read in part and get
  a note. So does a matrix with more than 16 combinations in one command.
- **Agents it does not know**, and calls to a model's API without an agent. That includes agents
  built with a framework in a Python script, such as Google ADK, LangChain or CrewAI.
- **Gates it does not know.** A check that an earlier job or step makes in a script, such as a
  permission lookup, is not recognized. The agent is reported as exposed; accept the finding with a reason.
- **Labels that another workflow applies.** A labeler that runs on anyone's pull request makes a
  label gate worthless.
- **An agent that edits files.** Without a shell it can still change a script that a later step runs.
- **Settings and CI together.** Permissions in the repository's `.claude/settings.json` are reported
  on their own, not added to the agents that CI starts.
- **GitHub's own settings**: default token permissions (an unset `permissions:` block is reported as
  possibly writable), environments and branch protection.
- **What happens at run time.** An agent started by `push` that reads issues through a tool is
  exposed, and looks safe here. That is what [`sanitaire guard`](/docs/guard) covers.

It is not a general secret scanner or Actions linter:
- A password in a command is found after `--password`, in `PGPASSWORD` and `MYSQL_PWD`, and after the
  short option of programs known to read one (`mysql`, `sshpass`, `docker login` and a few others).
  Another program's `-p` is not reported.
- Not detected: `curl -u user:password`, a password in an `https://` address, and a plain value under
  a name like `LINEAR_API_KEY` in `.mcp.json` whose form is not known.
- Run gitleaks and zizmor too (this repository does). They cover template injection, unpinned actions
  and leaked secrets everywhere.
- Directories of dependencies and build output (`node_modules`, `target`, `vendor` and the like) are
  not searched for settings.
