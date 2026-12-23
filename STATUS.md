# Sanitaire: status and plan

The single source of truth for where the project stands and where it is going. Whoever picks up the
work, any agent or any person, starts here, then reads `AGENTS.md` for how to work in this
repository. Update this file at the end of every working session.

**Last updated:** 2026-12-23, while limiting how deeply an added policy may nest (ADR-0028).

## What Sanitaire is

A security tool for AI coding agents. Once an agent has read untrusted content, it withholds
credentials and risky actions, revokes what it issued to that agent, and proves what was revoked:
- **Provenance.** A Rust kernel records where the data an agent reads came from, as labels over a
  contact graph.
- **Decisions.** At every tool call it is asked about, it decides whether the action may happen, with
  Cedar policies refined per argument.
- **Revocation.** Once an agent is exposed, the broker revokes the high-sensitivity credentials it
  issued to it, and probes each one to show whether the revocation worked.

Containment across agents, and recovery, are Phase 5. They are not built.

Around the kernel sit a guard for Claude Code, an MCP gateway and launcher, a credential broker,
delegation tokens, plugins for agentgateway and ContextForge, Python and Node bindings, and
evaluations.

The bar is a flagship open-source project: built carefully, with every claim measured and reported
honestly, the unflattering numbers included.

## Where it stands

| # | Phase | Status |
|---|---|---|
| 1 | Foundations: semantics, TLA+ model, threat model, ADRs, monorepo | Done |
| 2 | Provenance kernel and its bindings | Done, except the WebAssembly build and publishing |
| 3 | Coding agents and CI: `sanitaire scan`, `sanitaire guard`, the TUI, incident replays, evaluations | Built; release work remains |
| 4 | Authority plane: launcher, gateway, plugins, broker, delegation, revocation, declassification | Nearly done |
| 5–10 | Containment, adapters everywhere, control plane, Observatory UI, Arena, hardening | Planned |

The detailed checklist is `docs/roadmap.md`. Design decisions are in `docs/adr/`, the
formal semantics in `specs/semantics/semantics-v0.1.md`, and the threat model in
`docs/threat-model.md`.

Measured so far (details in `docs/eval.md`):
- **Benign coding:** the guard interrupted 2 of 50 recorded Claude Code tasks, both by design. They
  are 2 of the 6 that read a web page; none of the other 44 was interrupted.
- **AgentDojo,** against a script that obeys every injection (no real model has been run): attack
  success fell from 99.5% to 3.3–8.2%, depending on the configuration. The kernel's bindings recover 8
  of the 51 tasks agent-level taint loses, for 3 more successful attacks in 609.
- **MCPHunt's** 3,615 published traces through the gateway: credential scanning stops 80 of 374
  policy-violating leaks, all by recognizing known credential formats. That cuts propagation from
  26.0% to 20.4% and interrupts 0.3% of clean runs.
- **agentgateway 1.7.0:** the ExtMcp processor passes a live end-to-end check
  (`just live-agentgateway`).

The repository is public at https://github.com/ShreeBohara/sanitaire (since 2026-11-29).

## Paused work: pick up here

Paused on 2026-11-29. The owner approved all three.

1. **ContextForge live check (half done).** ContextForge 1.1.2 and cpex 0.1.4 are installed in a
   virtual environment outside the repository. Remaining:
   - install `python/contextforge` into that environment;
   - serve the two MCP servers in `eval/plugins/servers/` over HTTP and register them as
     ContextForge gateways;
   - put their gateway ids in the plugin's `gateways` setting and enable plugins (`PLUGINS_ENABLED`,
     `PLUGIN_CONFIG_FILE`);
   - repeat the checks of `eval/plugins/agentgateway_live.py` through ContextForge's MCP endpoint,
     and save the result as `eval/plugins/contextforge_live.py`.
2. **Value-level confidentiality.** MCPHunt shows the gap. Scanning catches only credentials with a
   known format; declaring servers secret blocks nearly every task.
   - Design how the gateway labels only the arguments that carry a secret the caller read. ADR
     first.
   - Target: fewer than 20.4% policy-violating, with at most 1% of clean runs interrupted.
   - Don't tune to MCPHunt's canaries; keep a held-out check.
3. **Git credential helper** behind the MCP launcher (roadmap, Phase 4). It must reach a process
   outside the agent's sandbox.

## Short-term plan

A suggested order; decide again with fresh information.
- **CI green on all three operating systems.** GitHub often has no machine for a macOS job: 45 of 148
  first tries since 30 November, and nearly half of those on 22 December. So a run asks for at most
  one, and `CI OK` fails if it gets none (`.github/scripts/ci_ok.py`): re-run the failed jobs.
- **Triage Dependabot's first ten pull requests.** Don't merge `prost` 0.10 → 0.14 (#7, #8): 0.10
  matches `biscuit-auth`'s, and so does the kernel's `base64` 0.13. Most of the others are routine.
- **Finish the paused work** above.
- **Start the UI track** (below): choose the first deliverable and build it.
- **First public release** (Phase 3): release binaries, the GitHub Action, the pre-commit hook,
  one-command install.

These need the owner:
- Follow `docs/releasing.md` for the first release: a few settings, the version, the tag, the draft.
- Reserve the package names on PyPI, npm and crates.io, and set up trusted publishing.
- A Cloudflare account for the docs site.
- An API key and a budget for real-model AgentDojo runs.
- Accounts for the AWS STS and 1Password backends.

## Long-term plan

The phases after 4 (detail in `docs/roadmap.md`):
- **5. Containment and recovery:**
  - a SEIQR controller, tracing and minimum-cost cuts;
  - actuators: sandboxes, egress, identity providers;
  - write-time labels for memory, and release criteria.
- **6. Everywhere:** ten framework adapters, an A2A provenance extension, a portable label spec,
  OpenTelemetry.
- **7. Control plane and evidence:** `sanitaire serve`, Merkle proofs, OCSF and Agent BOM exports,
  self-hosting.
- **8. Observatory (v1.0):** a real-time web UI, and a zero-cost in-browser playground.
- **9. Arena and research:** an open containment benchmark, adaptive attackers, a preprint.
- **10. Radar, hardening, ecosystem (v2.0):** learned triage that can only tighten, SLSA L3, a
  conformance suite.

The scoreboard is containment, not attack-success rates alone: time to containment, collateral
quarantine, revocation completeness and recovery fidelity.

## UI: a first-class track

The owner wants the UI clean, fast, efficient and modern, not an afterthought to the backend.
- **Today:** a docs site (`ts/docs`: Next.js 16, Fumadocs, Tailwind 4) with a bare landing page,
  and a terminal UI (`crates/tui`, ratatui).
- **Planned:** the web Observatory, in Phase 8. Consider pulling part of it forward.

The first deliverable, now being built, is a session report: one HTML file about one guarded session,
with what came in, what followed from it, and what was stopped. The earlier idea was a local web
console over the gateway's APIs. Those show each agent's compartment and credentials, but not the
contact graph, past decisions, the evidence log or receipts.

Other candidates, to weigh rather than follow:
- A landing page and docs that show the product working instead of describing it.
- The in-browser playground. It's blocked on the WebAssembly build, so look for another way.

Set a budget before choosing tools: for example, a first load under a second, a 10,000-node graph
at 60 fps, keyboard-first, accessible, light and dark themes, zero-cost hosting. Survey the current
options (frameworks, graph and WebGL renderers, component libraries), and record the choice in an
ADR.

## How to decide

This plan is a starting point, not orders. Before each milestone:
1. Read the relevant spec, ADRs and docs.
2. Look for something better: newer specs (MCP, AuthZEN, SPIFFE, OAuth), papers, tools,
   repositories, competing projects.
3. Write down the options and choose what is best for the project. Record design decisions in an
   ADR.
4. Measure the result and report it honestly.

Then update this file.

## Data and tools outside the repository

Never committed; ask the owner before any new download or paid API call.
- **MCPHunt traces:** 268 MB, Hugging Face `lihaonan0716/mcphunt-agent-traces` at revision
  `8f05fed6`. `python3 eval/mcphunt/replay.py --fetch` prints the download commands.
- **agentgateway 1.7.0:** `gh release download v1.7.0 -R agentgateway/agentgateway`.
- **ContextForge 1.1.2 and cpex 0.1.4:** from PyPI, in a virtual environment of their own.

## Session log

- **2026-12-23, policies (ADR-0028):**
  - Policies added to the baseline are limited before Cedar reads them: their length together, the length
    of each name and string, and the brackets, `if`s and operators in each policy. Brackets and `if`s have
    a limit of their own: after a syntax error, Cedar's parser tries every place where an expression could
    begin, and they add such places. What stands to the left of an `is` counts twice among the operators
    and in the length, because Cedar reads it twice. The error names the limit. Two new conformance
    vectors, `policy-limits.json` and `policy-lengths.json`, hold every binding to the same limits.
  - The limits fit the parser of Cedar 4.14.1. After an update of Cedar, measure the costliest texts again.
  - Cedar parses and validates on a thread of its own, so the caller's stack makes no difference.
    Decisions stay on the caller's thread.
  - The error does not say which file a policy came from: the kernel gets text, not files. The guard joins
    the user's policies and the project's, so naming the file is up to the guard.
- **2026-12-23, tokens (ADR-0027):**
  - What a token may hold is limited before its signatures are checked: its length, its blocks, its keys
    (Ed25519 only), the facts in a block, the strings in a table, and the text the facts name. Kernels
    hold the tokens they issue to the same limits, and a new conformance vector, `token-limits.json`,
    holds every binding to them.
  - The kernel reads a provenance token's facts itself. No Datalog engine runs, so there is no time
    budget any more. No older conformance vector changed.
  - Grants that add nothing are dropped at every hop, at most 512 may be left, and bindings are narrowed
    up to a limit. An endorsement covers the fields that its own block lists, not those of other blocks.
  - Tokens are read only in their binary form. Two tests check a built program for that, on macOS and
    Linux, not on Windows.
  - The fuzz targets `verify_token` and `verify_delegation` now take encoded blocks, signed by the
    token's holder, a stranger or a trusted kernel.
  - `biscuit-auth` 7 came out on 2026-12-10. It brings limits of its own, and narrows the clock switch that
    keeps the WebAssembly build waiting (`docs/kernel.md`). It also changes the interfaces the kernel reads
    blocks through. We did not try it.
- **2026-12-22, claims in the README and docs:**
  - The README, the docs home page, the roadmap and this file now say only what is built and measured.
    Containment across agents, and recovery, are called planned.
  - Figures corrected against `eval/*/results.md`: MCPHunt 20.4% and 0.3%, AgentDojo up to 8.2%.
  - So do `sanitaire --help`, the Python package's description and the control crosswalk, where
    what rests on Phase 5 is planned, not covered.
- **2026-12-22, revocation (ADR-0024):**
  - An expiry no longer counts as proof. A revocation ends as proven dead, expired or cannot be
    revoked, and only the first makes a receipt complete.
  - A probe counts only if the server that issued the credential answered it, and that server also
    grants a control request made with the broker's own authority.
  - A GitHub token's secret is kept for a day after its expiry, so a real probe can still run.
  - Each fence or operator's request gets its own receipt, naming its own cause. The format is
    `sanitaire.receipt/v2`; older receipts are refused. The whole receipt is signed, so an edit to any
    part of it is refused.
  - `broker revoke` and `broker verify` exit by what is recorded.
  - Tested against fakes for GitHub. CI tests OpenBao against a real server.
  - The log decides which revocations are owed. Later hook calls of any session finish what a killed
    hook or an ended session left. Nothing runs in the background.
  - The launcher renews credentials before they expire, revokes the ones it replaces, and revokes on
    `SIGHUP`, `SIGINT` and `SIGTERM`. Renewal was tried in Claude Code 2.1.355, with a stand-in for the
    model and a fake OpenBao, not with a real issuer.
  - Left as it is: stopped during a renewal at a slow server, the launcher leaves the credential being
    issued. It works until it expires, and nothing says so.
  - Not fixed: a credential rotated by hand and read again after a release raises no second alarm. The
    guard should give it a new id after each release.
  - Left as it is: a credential the broker refuses before it is on record gets one try to revoke it.
    If that fails, the error says to do it by hand, and `broker verify` does not know about it.
  - Not fixed: the gateway does not revoke a credential it replaces when it renews.
  - Afterwards, the leftovers of its review: an operator's revocation also holds during a renewal,
    every held-back call is answered, a clean session's hook waits a second at most for its own old
    credential, and a revocation ends although `session.json` is gone. A new credential reaches the
    server although the log cannot be read just then, a client that leaves during a renewal is not
    waited for, and an answer the launcher cannot parse still answers its call.
  - Then smaller fixes: `broker revoke`, and a launcher that leaves, also revoke a credential whose
    session's log cannot take the request. The broker's own record has it then, and there is no
    receipt. A clean session's hooks spend the whole budget on what a fence or a person asked for. The
    checks of `broker.toml` quote no value, and `broker doctor` escapes what a server answers. A
    server whose handshake holds half an emoji can be restarted, and one that asks such a question
    gets an error instead of waiting for ever.
  - Left as it is: with a credential server that needs more than about half a second per answer, the
    launcher gives up, and so do hooks on a credential that was replaced or given back, or on what
    another session left open. `broker verify` waits longer.
  - Then `broker verify` stopped giving an all-clear that the files cannot back up. It fails if a
    credential may still work and the session's log does not show its issue, or the request that an
    exposure made. An exposed session's hook revokes such a credential. A request is on the broker's
    record before it waits for the session's log, so it is carried out even if the launcher is killed
    meanwhile. A credential of low sensitivity, or one that is still being issued, is left alone. A
    hook reads only its own session's credentials, so old ones on file do not slow it down. Still
    open: a log cut back to just after the issue looks whole if `session.json` was made anew too, or
    if only an operator had asked.
  - A receipt counts from the first request. If the log took one only later, the outcome in the log
    carries the first one's time (`asked_ms`), by the broker's own record.
  - A request to revoke that was cut off gets into the log when a hook or `broker verify` finishes it,
    so there is a receipt. One `broker revoke` for several credentials works if a log made anew knows
    only some of them. A credential refused on a full disk is not named as working once it is dead.
  - A hook's wait for a session's lock counts against its budget. If the broker cannot save when the
    next try is due, a clean session waits a second per call, not the whole budget.
  - A revocation whose log was lost and made anew ends. The old log gets the outcome if it comes back
    and `broker verify` runs.
  - The launcher answers a client's request that it cannot read whole, and compares a handshake that
    it cannot read whole. OpenBao policy names that OpenBao would change are refused.
- **2026-11-29:**
  - MCPHunt replay.
  - Repository published: history rewritten to a no-reply author address, every commit signed.
  - agentgateway live check, and the handoff files.
  - Paused before the ContextForge live check, value-level confidentiality and the git credential
    helper.
- **2026-11-25:** gateway plugins, typed declassification and value binding, and the AgentDojo
  utility delta.
- **Earlier:** Phases 1–3 and the rest of Phase 4 (see `git log` and `docs/roadmap.md`).
