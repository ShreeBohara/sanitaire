---
title: "ADR-0023: A clean scan has to be earned"
description: The scanner reads commands as a shell does and follows them into the repository's own files. What it could not analyze fails the scan, what it did not follow is a note, and accepting a finding takes a written reason and keeps it in the counts.
---

**Status:** accepted · 2026-12-21

## Context
- **False all-clears are the worst result a scanner can give.** An audit found that the scanner knew
  `claude -p` on one line and nothing else. The same agent started through `npx`, or with a line
  continuation, gave no finding and exit status 0. So did an MCP configuration with a comment in it,
  whose plaintext token was dropped with the file.
- **False alarms cost the same trust.** Every option that starts with `-p` counted as a password, in
  the guard and the gateway too. Any agent with a tool list was told as the Clinejection attack.
- **Advice must work.** The scanner recommended a label gate and then did not recognize it, and no
  finding could be accepted.

## Decision
- **Read commands, do not match lines.** A small, tolerant shell reader yields the commands a script
  runs. Wrappers are peeled off until a program is left, and a table says which programs are agents.
  - A full shell parser was considered. Scripts in workflows hold `${{ }}` expressions, PowerShell and
    cmd, which strict parsers reject, and a rejected script would again be a gap.
  - The reader has fixed bounds on nesting, words and commands, since repositories are hostile input.
  - `cmd` and PowerShell quote differently, so scripts that name them are read by their own rules.
- **Do not trust the reader alone.** A tolerant reader that misreads one quote can swallow the rest of
  a script. A review found three ways to cause that. Two checks catch the next one:
  - a script that ends inside a quote, a here-document or a `${` was not analyzed, so it is SAN301;
  - the line patterns that the reader replaced stay as a cross-check. Each line is read on its own,
    so earlier lines cannot hide it. A match that the reader did not find is reported.
- **Follow what is in the repository.** Scripts, package scripts, recipes, local actions and local
  reusable workflows are read. No link leads out of the repository.
- **Three outcomes, not two.**
  - A file the scanner is responsible for and could not analyze is a finding, SAN301. It counts as
    critical for `--fail-on`, because it could hold anything. A separate exit status was considered;
    scripts that only test for failure would treat it the same, and a finding also reaches code
    scanning. Accepting one clears the exit status, but the report stays incomplete.
  - A script that was not followed is a note. Failing on those would fail most repositories, and a
    check that always fails is turned off.
  - Everything else is read.
- **Gates are parsed, and unknown ones do not count.** An `if:` is evaluated for one question: can an
  account without write access make it true? A condition that does not parse leaves the job exposed.
  An action's own check counts only for the events where its documentation or its source shows it.
  Today those actions are Anthropic's, Codex's and OpenCode's. A needed job's gate counts too, because
  GitHub skips the jobs that need a skipped one.
- **Text for a file may be a script.** Whether a later step runs it often cannot be told, so an agent
  in it counts unless the file is a document or nothing comes after it.
- **One limit for all the work.** Limits for each script and step do not bound a scan, because a
  repository can have any number of both. Each script is read once per set of values. The work is
  counted in units, not in time, so that the same repository gives the same report everywhere.
- **Reading files is a power too.** Secrets that earlier steps leave on the runner count for an agent
  that can send something out. Which actions leave one is assumed, not known.
- **A start-up command is shown, and medium.** Settings that run a program when somebody opens the
  repository are how AI Hulud spread. Thousands of honest projects have them too, so failing on each
  would get the check turned off. Only a sign of an attack makes one high. Signs can be avoided, so
  the finding stays without them and shows the command. Accepting one takes its whole message, because
  whoever writes the command writes most of it.
- **Old versions are told from a built-in list.** The scanner does not go online. It holds the commits
  of `anthropics/claude-code-action` up to the first release with the fix. If it cannot tell the
  version, it says so.
- **An agent's story matches what it can do.** Only an agent that can run any command is told as
  critical cache poisoning. One limited to some commands is high, and one that can only read or label
  is treated as having no shell.
- **Suppression is one file with a required reason.** `.sanitaire-scan.yml` names the rule and the
  file. Comments in place were considered; JSON has none. Suppressed findings stay in every format
  and in the counts.

## Consequences
- Repositories that passed may now fail. That is the point.
- The tables of agents, wrappers and read-only commands need upkeep. A missing entry is a missed
  agent, so `docs/scan.md` says that a clean result is not proof. The same goes for the settings that
  can start a program. The list of releases needs an update with each new advisory, not with each
  release.
- A password after an unknown program's `-p` is no longer found. gitleaks covers more there.
- Whoever can edit the suppression file can silence the scanner, as with any file in the repository.
