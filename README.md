# Sanitaire

> **Assume the injection lands. Contain the outbreak. Prove it's over.**

Sanitaire is an open-source containment layer for AI agent swarms.

- **Tracks provenance:** where data came from as it moves between agents, tools, memory and CI.
- **Withholds authority:** credentials and sensitive tools are kept from anything exposed to
  untrusted input.
- **Contains outbreaks:** when a prompt injection lands anyway, it revokes the derived authority
  everywhere the exposure spread, verifies that the revocation actually took effect, and recovers the
  swarm, leaving signed containment receipts.

> **Status: pre-alpha, Phases 3 and 4 of 10 (coding agents and CI; the authority plane).** The
> semantics, formal model and threat model came first; the Rust kernel and its Python and Node
> bindings implement them. `sanitaire scan` finds agent attack paths in CI, `sanitaire guard` gates
> Claude Code sessions by what they have read, `sanitaire broker` issues credentials only to
> clean sessions and proves their revocation when a session is exposed, and `sanitaire gateway`
> gates MCP calls over HTTP for any agent that proves a SPIFFE identity, in one contact graph shared
> by all of them, which agentgateway and ContextForge ask too. Nothing is published to a package
> registry yet.

## Try the guard

```bash
cargo install --path crates/cli   # until release binaries exist
sanitaire guard install           # Claude Code hooks in ~/.claude/settings.json
sanitaire guard doctor
sanitaire tui                     # watch sessions live, and approve what waits for you
```

![sanitaire tui: a session exposed by an issue it read, with a push and a publish waiting for approval](docs/assets/tui.svg)

From then on, a Claude Code session that reads a web page, an issue or an MCP result can't push,
publish, deploy, send data to a new host or read a credential without your approval. The approval
is bound to the exact command. Ordinary work is not interrupted. See the
[guide](docs/guard.md).

## Why

Prompt injection is not going to be solved inside the model, so the defensible move is to assume
it succeeds and limit what follows. In 2026 the damaging incidents spread through delegation and
shared resources: CI caches, workflow triggers, shared tools and agent memory. They succeeded because
credentials stayed live after they should have been revoked.

Today's agent identity platforms revoke one identity at a time. No tool, commercial or open source,
does all of the following:
- conditions credential issuance on what an agent has been exposed to;
- revokes the authority derived from it along every path the exposure took;
- proves that revocation worked.

That is Sanitaire's job.

| Verb | What it does |
|---|---|
| **Map** | Find paths from untrusted input to authority before you deploy |
| **Gate** | Condition authority on provenance at runtime; secrets never enter model context |
| **Contain** | Epidemic control across agents, tools, memory and CI, with bounded collateral |
| **Recover** | Cascading, *verified* revocation, remediation and release |
| **Prove** | Hash-chained, signed containment receipts |

## What's here today

| Path | What |
|---|---|
| [`specs/semantics/semantics-v0.1.md`](specs/semantics/semantics-v0.1.md) | The precise model: SEIQR compartments, labels, the gate, containment, revocation, recovery, evidence |
| [`specs/tla/`](specs/tla/README.md) | TLA+ model of the cascade; TLC checks 7 invariants plus liveness over ~700k states, with non-vacuity witnesses |
| [`docs/threat-model.md`](docs/threat-model.md) | Assets, adversaries, trust boundaries, STRIDE, attack trees |
| [`docs/control-crosswalk.md`](docs/control-crosswalk.md) | Mapping to OWASP Agentic and LLM Top 10 (2026), MITRE ATLAS, NIST, CoSAI, EU AI Act |
| [`docs/adr/`](docs/adr) | Architecture decisions |
| [`crates/kernel`](crates/kernel) | The provenance kernel: contact graph, compartments, Cedar gate, evidence log, provenance tokens, and delegation tokens whose hops only narrow and carry the delegator's exposure; typed declassification and values a principal binds, both checked on the value itself, so an exposed agent keeps working where it is safe ([guide](docs/kernel.md)) |
| [`crates/scan`](crates/scan) | `sanitaire scan`: attack paths for AI agents in CI workflows and agent configurations, as text, JSON or SARIF ([guide](docs/scan.md)) |
| [`crates/guard`](crates/guard) | `sanitaire guard`: Claude Code hooks backed by a per-session kernel, with incident replays of Clinejection, PocketOS and the GitHub and Supabase MCP leaks ([guide](docs/guard.md)) |
| [`crates/broker`](crates/broker) | `sanitaire broker`: short-lived OpenBao and GitHub App credentials issued through the session's gate, revoked with everything derived from them when the session is exposed, each one probed, and receipts that verify offline and say which were proven dead, which only expired and which are still open; each records its holder's RFC 8693 `act` chain, and delegation tokens trade for credentials through token exchange ([guide](docs/authority.md)) |
| [`crates/gateway`](crates/gateway) | `sanitaire gateway`: MCP servers relayed over Streamable HTTP (2026-07-28 and 2025-11-25) to callers that prove a SPIFFE identity with an X.509- or JWT-SVID; every call a gate decision in one contact graph, so exposure crosses agents through the servers they share; tool lists filtered, refusals as tool errors, server handles bound to their caller, and the same decisions through the AuthZEN API; each caller's own credentials from the broker, revoked with proof when it is fenced, and RFC 8693 token exchange over HTTP ([guide](docs/gateway.md)) |
| [`crates/agentgateway`](crates/agentgateway), [`python/contextforge`](python/contextforge) | agentgateway and ContextForge as enforcement points of the gateway: an ExtMcp processor and a ContextForge plugin that make every MCP call those gateways relay a decision in the same contact graph, record every answer before the caller sees it, and refuse on any failure; each enforcement point held to the agents it fronts ([guide](docs/plugins.md)) |
| [`crates/mcp`](crates/mcp) | `sanitaire mcp run`: MCP servers started with a withheld environment and broker credentials for the session; their calls refused and credentials revoked once the session reads untrusted content, and fresh credentials through a restart once it is clean or before they expire ([guide](docs/authority.md#mcp-servers)) |
| [`eval/`](eval) | A 50-task benign coding suite recorded with Claude Code, in which the guard stopped 2 tasks, both by design, and denied nothing outright; and AgentDojo with Sanitaire as the defense, against an agent that obeys every injection: attack success falls from 99.5% to 3.3–7.7% across configurations, and the principal's bindings, checked by the kernel, recover 8 of the 51 benign tasks that agent-level taint loses for 3 more successful attacks in 609; and MCPHunt's 3,615 published traces replayed through the gateway, whose credential scanner cuts policy-violating credential propagation from 26.0% to 20.3% while interrupting 0.6% of clean runs, where declaring the servers secret stops all of it but interrupts 96% of clean runs ([results](docs/eval.md)) |
| [`eval/incidents`](eval/incidents) | Clinejection, PocketOS and the GitHub and Supabase MCP leaks replayed in containers: all four land without the guard and are blocked with it ([results](docs/replays.md)) |
| [`crates/schema`](crates/schema) | Wire types: the single source of truth for the JSON Schema, TypeScript and Pydantic |
| [`python/sdk`](python/sdk), [`ts/kernel`](ts/kernel) | The kernel in Python (PyO3) and Node (napi-rs), behind one JSON boundary |
| [`conformance/vectors`](conformance/vectors) | Documents every runtime must reproduce exactly |
| [`fuzz`](fuzz) | Fuzz targets for every untrusted input |
| [`docs/roadmap.md`](docs/roadmap.md) | The ten phases |

## Development

You need Rust (via rustup), [uv](https://docs.astral.sh/uv/), Node 22.12+ with pnpm,
[just](https://just.systems), and Java 11+ for the TLA+ checks.

```bash
just setup        # toolchains and dependencies (builds the kernel for Python)
just test         # Rust, Python and TypeScript tests, including the conformance vectors
just codegen      # regenerate schema, fixtures, conformance expectations, Pydantic and TypeScript types
just tla          # model-check the cascade protocol
just latency      # decision-latency percentiles and exposure timings
just guard-latency  # hook latency, process start included
just fuzz policies 60   # fuzz a target (needs a nightly toolchain and cargo-fuzz)
just ci           # everything CI runs
```

Picking up the work? [`STATUS.md`](STATUS.md) says where the project stands and what comes next, and
[`AGENTS.md`](AGENTS.md) says how to work here, for people and coding agents alike.

## Origin

Sanitaire began as **CORDON**, built in one day at AGI House's Agent Identity Build Day (June 2026):
[cordon-agi-house](https://github.com/ShreeBohara/cordon-agi-house), tag `v1.0.0-hackathon`. The
name comes from *cordon sanitaire*, the quarantine line drawn around an outbreak.

## Related work

Sanitaire builds on, and cites rather than re-claims:
- information-flow control for agents: CaMeL, FIDES, Progent, ROPE, PACT;
- the fence theorem (PlanTERS);
- cross-agent taint (SafeFlow) and patient-zero attribution (CASPIAN);
- epidemic models of agent infection (Agent Smith; Le et al., 2026);
- capability delegation with cascading revocation (DelegateGuard, HBHC, AgentCap).

"Cordon-MAS" (arXiv:2605.26754) is unrelated work with a similar name. References are listed in
the semantics.

## License

[Apache-2.0](LICENSE).
