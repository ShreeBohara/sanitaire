---
title: sanitaire scan
description: Static attack-path analysis for AI agents in CI and in developer workspaces.
---

`sanitaire scan` reads a repository and reports paths from untrusted input to authority. It
targets the configurations behind this year's agent incidents:
- an issue title that steered a triage bot into poisoning the Actions cache of a publishing
  workflow (Clinejection);
- a bot's comment that a privileged agent workflow obeyed (Google ADK);
- credentials that "don't ask again" saved into a committed settings file (Apiiro);
- settings that run a program on the computer of whoever opens the repository (AI Hulud).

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
| SAN108 `vulnerable-agent-action` | high, medium if the version cannot be told | `anthropics/claude-code-action` before 1.0.298, in a workflow, in an action of the repository or in `actions.lock` ([details](#versions-of-claude-code-action)) | GHSA-3p87-cmgv-85j2 |
| SAN201 `claude-local-settings-committed` | medium | `.claude/settings.local.json` under version control | Apiiro |
| SAN202 `secret-in-agent-config` | critical | Plaintext credentials in the settings of agents or in MCP configurations | Apiiro, infostealer reports |
| SAN203 `permission-bypass` | medium | `bypassPermissions`, `Bash(*)`, `--dangerously-skip-permissions`, `--yolo` in settings, scripts or unattended CI agents | Agents deleting home directories in YOLO mode |
| SAN204 `unpinned-mcp-server` | low | MCP servers launched from packages or images without a pinned version | Supply-chain compromises of CI tools |
| SAN205 `startup-command` | medium, high with a sign of an attack | Settings that run a command when somebody opens the repository ([details](#commands-that-run-when-a-repository-is-opened)) | AI Hulud |
| SAN301 `file-not-analyzed` | high, fails at every level | A workflow, settings file, MCP configuration, lock file or suppression file that could not be read or parsed | A clean result must mean the files were read |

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

## Versions of claude-code-action

Before 1.0.298, someone without write access to a repository may be able to run commands in a job of
`anthropics/claude-code-action`, or reach its credentials
([GHSA-3p87-cmgv-85j2](https://github.com/anthropics/claude-code-action/security/advisories/GHSA-3p87-cmgv-85j2)).
SAN108 checks every use of it, whatever starts the workflow:

| Reference | Result |
|---|---|
| `v1`, `main`, `v1.0.298` or later | Nothing. `v1` moves with every release |
| `v1.0.297` or earlier, `v0`, `beta` | High. The last two do not get the fix, so [move to `v1`](https://github.com/anthropics/claude-code-action/blob/main/docs/migration-guide.md) |
| The commit of a release | By the version of that commit. If the comment behind it says something else, the finding says so. Three commits have more than one version, and each is right |
| Another commit, with a later version in its comment | A note, because the scanner cannot check the comment |
| Any other commit, branch or tag, a version that an expression gives, or a copy under another owner | Medium, because the scanner cannot tell the version |

- The scanner does not go online. It holds a list of all releases up to 1.0.298, with their commits.
- It looks for references in workflows and in the repository's own actions. It reads inputs,
  variables and matrices too, because some actions run another one that these name.
- An `actions.lock` file
  [decides which commit runs](https://docs.github.com/en/actions/concepts/security/workflow-dependency-lockfiles),
  even after the tag has moved on. So `v1` can be an old version. The finding is then in
  `actions.lock`, and `gh actions-lock --relock` updates it. The file also names actions that other
  actions use. For the repository's own actions it counts only if it lists every workflow that uses
  something. Any other workflow gets what the tag points to.
- `v1` got the fix on 12 December 2026. If a workflow ran on text from outsiders before that, replace
  the secrets it uses.

## Commands that run when a repository is opened

Some settings run a program on the computer of whoever opens the repository. Most products ask once
whether the folder is trusted, and not about each command. In December 2026 the
[AI Hulud](https://www.air.security/blog-posts/ai-hulud) worm planted such settings in the
repositories of stolen accounts. SAN205 reports these commands:

| Settings | Commands | Question before they run |
|---|---|---|
| Claude Code: `.claude/settings.json` | [Hooks](https://code.claude.com/docs/en/hooks) at `SessionStart` and `InstructionsLoaded`. `statusLine`, `fileSuggestion`, `apiKeyHelper`, `otelHeadersHelper`, `awsAuthRefresh`, `awsCredentialExport` and `gcpAuthRefresh`. Servers in `.mcp.json` that [these settings approve](https://code.claude.com/docs/en/mcp#project-server-approvals-and-workspace-trust) | Trust in the folder, and [none with `claude -p`](https://code.claude.com/docs/en/permissions#what-runs-before-you-trust-a-folder) |
| Gemini CLI: `.gemini/settings.json` | [Hooks](https://github.com/google-gemini/gemini-cli/blob/main/docs/hooks/index.md) at `SessionStart`. `tools.discoveryCommand`, `mcp.serverCommand` and [MCP servers](https://github.com/google-gemini/gemini-cli/blob/main/docs/tools/mcp-server.md) | Trust in the folder, if that is on. By default it is off according to the [page about it](https://github.com/google-gemini/gemini-cli/blob/main/docs/cli/trusted-folders.md), and on according to the [list of settings](https://github.com/google-gemini/gemini-cli/blob/main/docs/reference/configuration.md) and the source |
| Cursor, [now named Grok Build](https://cursor.com/changelog): `.cursor/hooks.json` | [Hooks](https://docs.grok.com/build/agents-window/hooks) at `sessionStart` and `workspaceOpen` | [None by default](https://docs.grok.com/build/agents-window/agent/security) |
| Grok Build in the terminal: `.grok/hooks/*.json` | [Hooks](https://docs.grok.com/build/features/hooks) at `SessionStart` | [Trust in the folder](https://docs.grok.com/build/features/hooks) |
| GitHub Copilot: `.github/hooks/*.json`, `.github/copilot/settings.json` | [Hooks](https://docs.github.com/en/copilot/reference/hooks-reference) at `sessionStart` | [Trust in the folder](https://docs.github.com/en/copilot/reference/copilot-cli-reference/cli-command-reference) |
| VS Code: `.vscode/tasks.json`, `.vscode/settings.json`, `*.code-workspace` | [Tasks](https://code.visualstudio.com/docs/debugtest/tasks) with `runOn` set to `folderOpen` or `worktreeCreated`, and the tasks they depend on | [Trust in the folder](https://code.visualstudio.com/docs/editing/workspaces/workspace-trust), and once whether tasks may start by themselves |
| Dev containers: `devcontainer.json` | [`initializeCommand`](https://github.com/devcontainers/spec/blob/main/docs/specs/devcontainerjson-reference.md), which runs outside of the container | Trust in the folder, in VS Code |

Hooks in `.claude/settings.json` also run in
[GitHub Copilot](https://docs.github.com/en/copilot/reference/hooks-reference),
[Grok Build](https://docs.grok.com/build/features/hooks) and, by default without a question, in
[Cursor](https://docs.grok.com/build/agents-window/reference/third-party-hooks). The finding names only
Claude Code, with one exception. With the `matcher` `clear` or `compact`, Claude Code runs a hook later
in the session. The others know no such limit, so that is a finding too, and it names them. A personal
`settings.local.json` counts only if it is under version control.

Many honest projects have such commands. So a finding is medium, which does not fail a scan by
default, and shows the command for you to judge. It is high if there is a sign of an attack. The
command:
- runs what it downloads, text that it decodes, or an encoded PowerShell command;
- runs a file whose name is not a program's, such as a font or a picture. The file may also come
  through a pipe or `<`;
- runs a program from `.github` itself, or from its folders for workflows and templates;
- runs a program larger than 1 MB, unless a package manager made it or Git does not track it. Without
  a `.git` folder, every file counts as tracked;
- holds a long piece of encoded text, invisible characters, or something behind 100 blanks;
- hides a command in what looks like a password;
- opens a shell for another machine, with `/dev/tcp`, `nc`, `ncat` or `socat`;
- is too long or nested too deeply to read to its end;
- is a VS Code task that shows up neither in the list of tasks nor on the screen.

These are the common forms. Somebody who knows them can avoid them, so read a medium finding too.

Other commands are reported only with such a sign:
- hooks at other moments of a session. A note counts them;
- MCP servers in `.mcp.json`, `.github/mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`,
  `.roo/mcp.json` and `*.code-workspace`, unless Claude Code's settings approve them. Claude Code
  asks about each server.
  [VS Code](https://code.visualstudio.com/docs/agents/concepts/trust-and-safety),
  [GitHub Copilot](https://docs.github.com/en/copilot/reference/copilot-cli-reference/cli-command-reference)
  and [Grok Build in the terminal](https://docs.grok.com/build/features/hooks) ask only for trust in
  the folder, and `claude -p` asks nothing. A note counts these servers;
- the other commands of a dev container, which run inside it. A download that runs is ordinary there,
  and no sign;
- code in a Cursor rule with `alwaysApply: true`, which the agent gets in every chat. A download is
  no sign there either.

These settings can start a program too, but the scanner does not read them. A note names each:
- `.codex/config.toml` and `.grok/config.toml`.
  [Codex](https://learn.chatgpt.com/docs/config-file/config-reference) and
  [Grok Build](https://docs.grok.com/build/features/mcp-servers) start the MCP servers in them once
  the folder is trusted, as Grok Build says on its page about
  [hooks](https://docs.grok.com/build/features/hooks);
- `opencode.json`, `opencode.jsonc` and `.opencode/plugins`. OpenCode starts the
  [MCP servers](https://opencode.ai/docs/mcp-servers/) and
  [plugins](https://opencode.ai/docs/plugins/) in them by itself;
- `.idea/startup.xml`, the
  [startup tasks](https://www.jetbrains.com/help/idea/settings-tools-startup-tasks.html) of JetBrains
  IDEs, which run once the
  [project is trusted](https://www.jetbrains.com/help/idea/project-security.html).

We tried this on 1,012 settings files from public repositories, picked because they hold hooks,
tasks, containers and the like. It found 1,023 commands at medium and 3 at high. Those 3 are attacks:
they run JavaScript in a file named as a font. We had only the settings, not the programs that they
run. So the numbers say nothing about signs that need the program itself, such as its size.

A finding shows the command letter by letter, on one line. A folder, variables or a shell of its own
that the settings give it are shown as part of it: `cd web && export PORT=80 && node server.js`.
There are these exceptions:
- What looks like a credential is masked.
- Invisible characters are spelled out.
- A command over 1,000 characters is shown without its middle.

The start of the command's SHA-256 then follows it. Masking alone adds one only for a long word that
looks random, because a short password could be guessed from it.

### What is masked

- **By its form:** the tokens of well-known services, and long words that look random.
- **By its name:** a value whose name has one of these as its last word: `key`, `token`, `secret`,
  `password`, `passwd`, `passphrase`, `pass`, `pwd`, `auth`, `authorization`, `cookie`, `credential`,
  `credentials` or `pat`. `API_KEY`, `apiKey` and `PGPASSWORD` do, but `KEY_FILE`, `DBPWD` and
  `--pattern` do not. The name can be that of
  - a variable: `NAME=…`, `NAME+=…`, `${NAME:-…}`, `setx NAME …` or `set -x NAME …`;
  - an option: `--name …`, `--name=…` or `/name:…`;
  - a header or a key in JSON: `Name: …` or `"name": "…"`.
- **By its place:** the password in `curl -u name:…`, and a name, a password or both before the `@` in a
  URL, if they hold nothing but unaccented letters, digits, `._+=-` and encoded letters such as `%40`.
- **What a helper prints:** each word or text in quotes after `echo`, `printf` and the like in a
  command such as `apiKeyHelper`, from 6 characters on. A `\n` at its end does not count. It is shown if
  it holds a `%` before a small letter, as in `%s` or `%5.1f`, or only letters after a `-`, as in
  `-NoNewline`.

Quotes and backslashes are never masked, because they tell what is text and what is code. A value that
may be a command stays, because otherwise this would be a place to hide one. So these can stay readable,
even if they are secret:
- a password in quotes that holds a blank, a backtick or one of `;|&<>)`. If the quotes are around the
  whole assignment, as in `make "API_KEY=a b"`, or there are none, as in `set API_KEY=a b` for `cmd`, it
  is masked up to there, and only the rest is shown;
- one that holds one of `({}`, a variable such as `$NAME`, or a backslash before a letter or digit;
- one after an option that begins with `-`, as in `--token -abc123`, because it may be another option;
- one that looks like an address, a path or a file: it holds `://`; it or a part of it after `,`, `:` or
  `=` begins with `/`, `./`, `../`, `~/` or `C:\`; it consists of words of small letters, digits and
  `_.@-` with `/` between them, as in `bin/tool`; or it has an ending of up to five letters and digits in
  one case, as in `run.js`. Any other single word is masked, even if it names a package, a program or a
  host, except for words such as `true`, `1`, `none` and `basic`;
- a secret under another name, such as `SESSION_ID=…`, or without any, as in `vault login …`;
- a name and a password in a URL that hold anything else, such as `$`, `!` or `#`, and all that follows
  the first `@`. The real host may be in there: `https://example.com#@example.org` leads to
  `example.com`.

An encoded letter in a URL can also be a variable: `%ab%` in `cmd`, or `%c` in a text for `printf`. The
mask may hide the real host then.

## Files that could not be analyzed

A file the scanner could not analyze is a SAN301 finding, never a pass:
- the text report ends with `INCOMPLETE`, and the exit status is 1 unless `--fail-on none`;
- the JSON report lists it under `errors`;
- the SARIF report has a result, an error under `toolExecutionNotifications`, and
  `executionSuccessful: false`.

A script that ends inside a quote, a here-document or a `${` counts as not analyzed too. The scanner
may have taken commands for text. So does a workflow in which one action hands inputs to an agent that
cannot be read.

A file may nest 127 levels deep in JSON and 256 in YAML, and the anchors and tags of a YAML file may
copy up to 64 MB. A file beyond that is not read.

A scan also has a limit on its total work, so that a hostile repository cannot keep it busy: about a
minute on a laptop. A repository that reaches it gets a SAN301 finding, because part of what its
workflows run was left out. A very large honest one, with hundreds of workflows that run large
scripts, can reach it too. `--exclude` leaves workflows out, and what is left out is not checked.
The commands in settings have a limit of their own.

Accepting a SAN301 finding, as described below, takes it out of the exit status. The report still
says `INCOMPLETE`, and SARIF still says `executionSuccessful: false`.

Credentials in such a file are still found, because they are searched for in its text. JSON with
comments and trailing commas, which VS Code and others accept, is read like any other. A symbolic
link that leaves the repository is not read, and is reported the same way.

Notes are weaker. Most name scripts a step runs that the scanner did not follow. They do not change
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
- `message` is optional: all that the finding says. The entry covers only that.
- `contains` is optional: text the finding's message must contain, to accept one of several.
- Without either, an entry also covers findings of that rule that appear in the file later.
- A suppressed finding no longer affects the exit status. It stays in every format with its reason,
  and has its own count. In SARIF it carries a `suppressions` entry.
- An entry that matches nothing gets a note, so that it can be removed.

A start-up command (SAN205) needs `message`. Whoever changes the command also writes most of the
message, so a part of it proves nothing. Copy the line below the finding's title, and put it on a line
of its own after `|-`, without quotes:

```yaml
suppress:
  - rule: SAN205
    file: .claude/settings.json
    message: |-
      Claude Code runs this hook when a session starts, once the folder is trusted: `node scripts/check-tools.js`.
    reason: It checks that the tools of this project are installed.
```

The finding comes back when anything in the message changes: the command, a sign of an attack, or only
the wording in a later release of the scanner. It does not come back when only the script changes that
the command runs, or a masked value. Only a new word in place of one that was masked for its random look
brings it back.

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
  unless it is a known agent, is given a command, or takes a prompt and a model key. An old
  `anthropics/claude-code-action` inside of either is seen only if `actions.lock` names it. One that
  was copied into this repository is not seen.
- **Values set at run time.** A command built from a step's output, `GITHUB_ENV`, a download or a
  file written earlier in the job is not followed. Where the command itself shows this, it gets a
  note. If a step gives a variable another value through `GITHUB_ENV`, the value in the workflow is
  still the one that is read. An action that an expression picks among several is not checked for its
  version.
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
- **What a start-up command does.** SAN205 shows the command. It does not read the script that the
  command runs, or what `npm run` starts. An attack without any of the signs stays at medium.
- **What a product puts into a start-up command.** What VS Code puts in for `${input:…}` and
  `${command:…}` is not followed. For `${config:…}` the scanner looks into `.vscode/settings.json`, or
  into the workspace file for a command from there. The person's own settings may say something else.
  For `${NAME:-TEXT}` in the settings of Claude Code and Gemini CLI, it also looks for signs in `TEXT`.
- **Other settings that run a program:**
  - the settings that only get a note, and hooks of Codex, which
    [asks about each](https://learn.chatgpt.com/docs/hooks);
  - hooks that call an address or a model instead of a command, and hooks of skills, subagents and
    plugins;
  - variables that `env` in Claude Code's settings sets for every program, such as `NODE_OPTIONS`;
  - extensions of VS Code, and
    [paths of programs](https://code.visualstudio.com/docs/editing/workspaces/workspace-trust) in
    `.vscode/settings.json`;
  - instructions such as `CLAUDE.md` and `AGENTS.md`, and other products.
- **Whether hooks are turned off.** `disableAllHooks` is not taken into account, because another
  settings file can turn them on again.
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
