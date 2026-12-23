# Sanitaire

> **Assume the injection lands. Withhold, revoke, prove.**

Sanitaire is an open-source security tool for AI coding agents. One day a web page, an issue or a
tool's answer will talk your agent into something you didn't ask for. Sanitaire doesn't try to spot
that text. It keeps track of what each agent has read. Once an agent has read something a stranger
could have written, Sanitaire:

- **withholds** credentials and risky actions from it;
- **revokes** the sensitive credentials it had issued to that agent;
- **proves** the result: it asks the server that issued a revoked credential whether it still works,
  and a signed receipt says which ones are proven dead and which are not.

Containment across many agents, and recovery, are planned. They are not built yet.

> **Status: pre-alpha.** There is no release yet, so you build it from source. Don't rely on it in
> production.

## Try the guard

The guard is the part to try first. It runs inside Claude Code, the only coding agent it supports so
far. You need [Rust](https://rustup.rs), a C compiler, and Claude Code 2.1.295 or later. Older
versions let a call through when a hook is missing or times out.

```bash
git clone https://github.com/ShreeBohara/sanitaire.git
cd sanitaire
cargo install --locked --path crates/cli
sanitaire guard install
sanitaire guard doctor
```

`guard install` adds hooks to `~/.claude/settings.json`; restart Claude Code afterwards.
`guard doctor` checks that they run and block. `sanitaire guard uninstall` removes them.

Once a session has read a web page, an issue or an MCP tool's result:
- The guard holds the calls it recognizes as risky, such as pushing, publishing, deploying or sending
  data to a new host, until you approve that exact call. You approve in Claude Code's own prompt, or
  in `sanitaire tui` when a session runs unattended.
- It refuses to let the session read credentials it recognizes, such as `.env` or
  `~/.aws/credentials`.
- `/clear` gives you a clean session again.

Some destructive commands, such as deleting a database, need your approval in every session.

![sanitaire tui with example data: a session exposed by an issue it read, with a push and a publish waiting for approval](docs/assets/tui.svg)

Withholding works as soon as the guard is installed. Revoking needs the
[broker](docs/authority.md), which gives sessions short-lived credentials from your OpenBao server or
GitHub App. It can revoke only what it issued, and lists the rest for you to rotate. The GitHub part
has been tested only against a fake GitHub.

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
- **Four real incidents.** A script repeats the damaging steps of Clinejection, PocketOS and the
  GitHub and Supabase MCP leaks against mock services. Without the guard they take effect. With it,
  each was refused or held for approval. This doesn't show that the guard would have stopped the whole
  incident: a real agent could take another path.
- **AgentDojo.** The agent is a script that obeys every injection; no real model has been run. Of 609
  attacks, 99.5% succeed without Sanitaire, and 3.3% to 8.2% with it, depending on the configuration.
  With nobody there to approve, 46 to 66 of the 97 ordinary tasks still finish.
- **MCPHunt.** We replayed 3,615 published agent traces through the gateway. It stopped 80 of 374
  leaks, all by recognizing known credential formats, so the leak rate fell from 26.0% to 20.4%. It
  interrupted 7 of 2,179 clean runs (0.3%).
- **Formal model.** The TLC model checker finds no violation of 7 invariants and 2 temporal properties
  in 707,056 states. The [model](specs/tla/README.md) describes containment across agents, which the
  code doesn't do yet.

The [evaluation](docs/eval.md) and [replay](docs/replays.md) guides explain the methods and their
limits.

## What's here today

| Path | What it is |
|---|---|
| [`crates/guard`](crates/guard) | `sanitaire guard`: the Claude Code hooks described above ([guide](docs/guard.md)) |
| [`crates/tui`](crates/tui) | `sanitaire tui`: a live view of your guard sessions ([guide](docs/guard.md#watching-sessions)) |
| [`crates/broker`](crates/broker) | `sanitaire broker`: issues credentials to clean sessions, revokes them and writes the receipts ([guide](docs/authority.md)) |
| [`crates/mcp`](crates/mcp) | `sanitaire mcp run`: starts an MCP server without your other environment variables, and with credentials issued for the session ([guide](docs/authority.md#mcp-servers)) |
| [`crates/gateway`](crates/gateway) | `sanitaire gateway`: applies the same rules to MCP calls over HTTP, from any agent with a SPIFFE identity ([guide](docs/gateway.md)) |
| [`crates/agentgateway`](crates/agentgateway), [`python/contextforge`](python/contextforge) | Plugins that let agentgateway and ContextForge ask the gateway about each MCP call; the second has not run inside a real ContextForge yet ([guide](docs/plugins.md)) |
| [`crates/scan`](crates/scan) | `sanitaire scan`: finds ways from untrusted input to secrets in CI workflows and agent configurations ([guide](docs/scan.md)) |
| [`crates/kernel`](crates/kernel) | The library that decides each action and keeps the hash-chained log ([guide](docs/kernel.md)) |
| [`python/sdk`](python/sdk), [`ts/kernel`](ts/kernel) | The kernel for Python and Node |
| [`crates/schema`](crates/schema), [`conformance/vectors`](conformance/vectors) | The shared data types, and test cases that every language must reproduce |
| [`specs`](specs) | The [rules in precise form](specs/semantics/semantics-v0.1.md) and the formal model |
| [`eval`](eval) | The code and results behind the numbers above |
| [`fuzz`](fuzz) | Fuzz targets for the kernel, its tokens and log, and gateway messages |
| [`docs`](docs) | The guides, the [threat model](docs/threat-model.md), the [decisions](docs/adr) and the [roadmap](docs/roadmap.md) |

## Development

You need Rust (via rustup), [uv](https://docs.astral.sh/uv/), Node 22.12+ with pnpm,
[just](https://just.systems) and Java 11+. `just setup` installs the dependencies, and `just` lists
every command. `just ci` runs most of what CI runs, and also needs `actionlint` and `zizmor`.

[`CONTRIBUTING.md`](CONTRIBUTING.md) has the ground rules, [`STATUS.md`](STATUS.md) says where the
project stands, and [`AGENTS.md`](AGENTS.md) says how to work here, for people and coding agents.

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
