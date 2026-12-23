# Sanitaire

> **Assume the injection lands. Withhold, revoke, prove.**

Sanitaire is an open-source security tool for AI coding agents. It assumes that one day a web page, an
issue or a tool's answer will talk your agent into something you didn't ask for. It doesn't try to
spot that text. It keeps track of what each agent has read, and once an agent has read something a
stranger could have written, Sanitaire:

- **withholds** credentials and risky actions from it;
- **revokes** the sensitive credentials it had issued to that agent;
- **proves** the result: it asks the server that issued a revoked credential whether it still works.
  Once every revocation has ended, a signed receipt says which credentials are proven dead and which
  are not.

Containment across many agents, and recovery, are planned but not built yet.

**Status: pre-alpha.** There is no release yet, so you build it from source. Don't rely on it in
production.

## Try the guard

The guard is the part to try first. It works with Claude Code, and no other coding agent yet. You need
[Rust](https://rustup.rs) and a C compiler. Use Claude Code 2.1.295 or later: older versions let a
call through when a hook is missing or times out.

```bash
git clone https://github.com/ShreeBohara/sanitaire.git
cd sanitaire
cargo install --locked --path crates/cli
sanitaire guard install
sanitaire guard doctor
```

`guard install` adds hooks to `~/.claude/settings.json`. `guard doctor` checks the setup and tries the
guard on a made-up session. Restart Claude Code afterwards. `sanitaire guard uninstall` removes the
hooks again.

Once a session has read a web page, an issue or an MCP tool's result:
- The guard holds the calls it recognizes as risky, such as pushing, publishing, deploying or sending
  data to a host it doesn't know, until you approve that exact call. You approve in Claude Code's own
  prompt, or in `sanitaire tui` when a session runs unattended.
- It refuses to let the session read credentials it recognizes, such as `.env` or
  `~/.aws/credentials`. After such an attempt it blocks the risky calls too, until you clear or
  release the session.
- `/clear` gives you a clean session again. Files that the exposed session wrote stay marked, and
  reading one exposes the new session.

Some destructive commands, such as `terraform destroy` or force-pushing `main`, need your approval in
every session.

![sanitaire tui with example data: a session exposed by an issue it read, with a push and a publish waiting for approval](docs/assets/tui.svg)

On its own, the guard only withholds. To revoke and prove, set up the [broker](docs/authority.md) too.
It issues short-lived credentials from your OpenBao server or GitHub App to the MCP servers a session
uses, and can revoke only what it issued. `git`, `gh` and other shell commands keep using your own
credentials. The guard lists any it saw the session read, for you to rotate. The GitHub part has been
tested only against a fake GitHub.

## What it doesn't do

- **It is a filter, not a sandbox.** The guard reads commands as text, so a command that hides what it
  does can get past it. [Pair it with a sandbox](docs/guard.md#pair-it-with-a-sandbox), and read
  [its limits](docs/guard.md#limits).
- **It doesn't know whether a page was hostile.** It goes by where text came from, so it also asks
  when nothing is wrong.
- **It trusts the repository you work in,** and doesn't see files you add to a prompt with `@`.

## What we measured

- **Ordinary work.** We recorded Claude Code on 50 coding tasks and replayed the recordings through
  the guard. None of the 44 tasks that read nothing untrusted was interrupted. Of the 6 that read a
  web page, 2 were.
- **Four known cases.** A script repeats the damaging steps of two real incidents (Clinejection and
  PocketOS) and two attacks that researchers demonstrated (the GitHub and Supabase MCP leaks), against
  mock services. Without the guard they take effect. With it, each one was refused or held for
  approval. That doesn't show that the guard would have stopped a whole incident: a real agent could
  take another path.
- **AgentDojo.** This tests the kernel behind an adapter, not the guard. The agent is a script that
  obeys every injection; no real model has been run. Of 609 attacks, 99.5% succeed without Sanitaire,
  and 3.3% to 8.2% with it, depending on the configuration. With nobody there to approve, 46 to 66 of
  the 97 ordinary tasks still finish.
- **MCPHunt.** We replayed 3,615 published agent traces through the gateway. It stopped 80 of 374
  leaks, all by recognizing known credential formats, so the leak rate fell from 26.0% to 20.4%. It
  interrupted 7 of 2,179 clean runs (0.3%), and refused 59 of 268 copies that the task needed.
  Declaring the servers secret stops every leak, but interrupts 96% of the clean runs.
- **Formal model.** A [TLA+ model](specs/tla/README.md) of the rules, including the planned
  containment, keeps its 7 invariants and 2 temporal properties in all 707,056 states of a small
  setup: three agents and three credentials. It checks the design, not the code.

The methods and their limits are in the [evaluation](docs/eval.md) and [replay](docs/replays.md) guides.

## What's here today

| Path | What it is |
|---|---|
| [`crates/guard`](crates/guard), [`crates/tui`](crates/tui) | `sanitaire guard` and `sanitaire tui`: the Claude Code hooks described above, and a live view of your sessions ([guide](docs/guard.md)) |
| [`crates/broker`](crates/broker) | `sanitaire broker`: issues credentials to clean sessions, revokes them and writes the receipts ([guide](docs/authority.md)) |
| [`crates/mcp`](crates/mcp) | `sanitaire mcp run`: starts an MCP server with only basic environment variables and the credentials issued for the session ([guide](docs/authority.md#mcp-servers)) |
| [`crates/gateway`](crates/gateway) | `sanitaire gateway`: decides on each MCP call over HTTP by what the calling agent has read; agents prove who they are with SPIFFE ([guide](docs/gateway.md)) |
| [`crates/agentgateway`](crates/agentgateway), [`python/contextforge`](python/contextforge) | Plugins that make agentgateway and ContextForge ask that gateway about each MCP call; the second hasn't run inside a real ContextForge yet ([guide](docs/plugins.md)) |
| [`crates/scan`](crates/scan) | `sanitaire scan`: finds known attack paths for AI agents in CI workflows and agent configurations ([guide](docs/scan.md)) |
| [`crates/kernel`](crates/kernel), [`python/sdk`](python/sdk), [`ts/kernel`](ts/kernel) | The library that decides each action and keeps the hash-chained log, for Rust, Python and Node ([guide](docs/kernel.md)) |
| [`crates/schema`](crates/schema), [`conformance/vectors`](conformance/vectors) | The shared data types, and test cases that every language must reproduce |
| [`specs`](specs) | The [exact rules](specs/semantics/semantics-v0.1.md) and the TLA+ model |
| [`eval`](eval) | The code and results behind the numbers above |
| [`fuzz`](fuzz) | Fuzz targets for the kernel, its tokens and log, and gateway messages |
| [`docs`](docs) | The guides, the [threat model](docs/threat-model.md), the [decisions](docs/adr) and the [roadmap](docs/roadmap.md) |

## Development

You need Rust (via rustup), [uv](https://docs.astral.sh/uv/), Node 22.12+ with pnpm,
[just](https://just.systems) and Java 11+. `just setup` installs the dependencies, and `just` lists
every command. `just ci` runs most of what CI runs, and also needs `actionlint` and `zizmor`.

[`STATUS.md`](STATUS.md) says where the project stands, and [`CONTRIBUTING.md`](CONTRIBUTING.md) and
[`AGENTS.md`](AGENTS.md) say how to work here. Please report security problems
[privately](SECURITY.md).

## Origin and related work

Sanitaire began as [CORDON](https://github.com/ShreeBohara/cordon-agi-house), a prototype built at AGI
House's Agent Identity Build Day in June 2026. The name comes from *cordon sanitaire*, the quarantine
line drawn around an outbreak.

It builds on published research, including CaMeL, FIDES, Progent, PlanTERS and SafeFlow. The semantics
list [all references](specs/semantics/semantics-v0.1.md#references). We looked for another tool that
withholds credentials by what an agent has read, revokes them, and proves that they are dead. We found
none as of December 2026.

## License

[Apache-2.0](LICENSE).
