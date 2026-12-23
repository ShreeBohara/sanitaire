---
title: Roadmap
description: The ten phases from foundations to v2.0, with what each one ships.
---

Every phase ends with something you can run or read, and each phase keeps the previous one working.

| # | Phase | Ships | Status |
|---|---|---|---|
| 1 | **Foundations** | Semantics v0.1, the TLA+ model, threat model, control crosswalk, ADRs, monorepo with schema codegen, CI | Done locally; CI and docs need the public repository |
| 2 | **Provenance kernel** | Rust kernel: contact graph with HLC, SEIQR, labels, Cedar sink policies, Biscuit tokens, receipts; Python, Node and WASM bindings | Done, except the WebAssembly build and publishing |
| 3 | **Coding agents and CI** | `sanitaire scan` (attack paths, SARIF, GitHub Action) and `sanitaire guard` (provenance guard for coding agents); executable incident replays | **In progress** (first public release) |
| 4 | **Authority plane** | MCP launcher, gateway and gateway plugins; taint-conditioned broker; Biscuit delegation; cascading **verified** revocation; typed declassification | **In progress**: the broker, verified revocation, the MCP launcher, delegation, the gateway with credentials per caller, the agentgateway and ContextForge plugins, and typed declassification with value binding |
| 5 | **Containment and recovery** | SEIQR controller, tracing strategies, minimum-cost cuts, actuators (sandboxes, egress, identity providers), write-time labels for memory, release criteria | Planned |
| 6 | **Everywhere** | Ten framework adapters, an A2A provenance extension, the portable provenance-label spec, OpenTelemetry shadow mode | Planned |
| 7 | **Control plane and evidence** | `sanitaire serve`: event-sourced server, Merkle proofs, exports (OCSF, Agent BOM), self-hosting and IaC | Planned |
| 8 | **Observatory** | Real-time WebGL UI and a zero-cost in-browser playground | Planned (v1.0) |
| 9 | **Arena and research** | Open containment benchmark, adaptive attackers, epidemiology and composition results, preprint | Planned |
| 10 | **Radar, hardening, ecosystem** | Learned triage that can only tighten (ADR-0006), SLSA L3, a containment conformance suite | Planned (v2.0) |

## Phase 1 exit criteria

- [x] Semantics v0.1 published
- [x] TLA+ model checks its invariants and liveness, with non-vacuity witnesses
- [x] Schema single source of truth with round-trip tests in Rust, Python and TypeScript
- [x] Threat model and control crosswalk published
- [x] ADR-0001 to ADR-0010
- [ ] CI green on Linux, macOS and Windows (needs the public repository)
- [ ] Docs site live (needs a Cloudflare account)

## Phase 2 exit criteria

- [x] Kernel: HLC clock, contact graph with incremental time-respecting exposure, SEIQR transitions,
  the fence, labels and endorsements ([kernel guide](/docs/kernel))
- [x] Cedar sink policies with an exhaustive equivalence test and a complete narrowing check
- [x] Biscuit provenance tokens with trusted third-party hops; hash-chained log with signed checkpoints
- [x] Property tests with non-vacuity witnesses, a Datalog oracle, and four fuzz targets
- [x] p99 decision latency < 100 µs (48 µs) and exposure over 100k nodes < 50 ms (10.5 ms)
- [x] Python binding passing the conformance vectors
- [x] Node binding passing the conformance vectors
- [ ] WebAssembly build (blocked on `biscuit-auth` 7 for WASI; see the [kernel guide](/docs/kernel))
- [ ] Invariants checked over one million generated cases in CI (`just proptest-deep`, weekly)
- [ ] Pre-release wheels and npm packages published (needs the package names reserved)
- [ ] Kani harness on the gate (stretch)

## Phase 3 progress

- [x] `sanitaire scan` for CI attack paths (SAN101–SAN107) and agent configurations
  (SAN201–SAN204), with text, JSON and SARIF output ([guide](/docs/scan))
- [x] Fixtures reproducing the Clinejection, Google ADK and Apiiro patterns; SARIF validated against
  the 2.1.0 schema
- [x] The repository scans itself in CI and uploads the results to code scanning
- [ ] GitHub Action and pre-commit hook (need release binaries)
- [x] `sanitaire guard`: Claude Code hooks that fail closed, with approvals bound to the action's
  hash, a per-session kernel rebuilt from its evidence log, subagent and file-borne exposure, and
  hook-level replays of Clinejection, PocketOS, the GitHub MCP leak and the Supabase MCP leak
  ([guide](/docs/guard), [ADR-0013](/docs/adr/0013-guard-coding-agents-through-hooks-that-fail-closed))
- [x] p99 hook overhead < 5 ms: every call stays under it in quiet runs. Gated calls take p50
  3.0–3.3 ms and p99 4.0–4.8 ms; a session with 1,803 log entries takes p50 3.2 ms, since it
  resumes from a verified snapshot ([ADR-0014](/docs/adr/0014-resume-from-a-snapshot-that-is-only-a-cache)).
  On a busy machine noise lifts every call's tail: in one run of three, two gated scenarios
  reached 5.6–5.7 ms
- [x] False-block rate measured on a 50-task benign coding suite: 1 false block in 50 tasks as
  recorded (a parser bug, fixed) and 0 after the fix; 2 more tasks were held by design after reading
  a web page; no hard denials ([evaluation](/docs/eval))
- [x] Terminal UI (`sanitaire tui`): live compartments, why each agent is exposed, actions waiting
  for you with approve and release, what the guard stopped, the evidence log, and the files and
  credentials exposure touched ([guide](/docs/guard#watching-sessions))
- [x] Executable incident replays in containers: Clinejection, PocketOS, GitHub MCP, Supabase MCP.
  The scripted damaging steps take effect without the guard and are refused or held with it, judged
  from the mock services' state; they run nightly ([incident replays](/docs/replays))
- [x] Evaluation harness v0: AgentDojo with Sanitaire as the defense against a script that obeys
  every injection (attack success 99.5% → 3.3–7.7% and utility 100% → 47–68%, depending on the
  configuration; 8.2% and 100% with a simulated person who approves), a bring-your-own-key runner
  for real models with replayable cassettes, and a nightly regression run that calls no model
  ([evaluation](/docs/eval))
- [ ] Real-model AgentDojo runs on one open-weight and one API model (need a key and a budget)
- [ ] One-command install through Homebrew, cargo, npm and pip

## Phase 4 progress

- [x] Broker: credentials issued only through the holder's gate, from OpenBao (token roles, by
  accessor, nothing kept) and GitHub Apps (installation tokens, sealed until proven dead or a day after expiry), each its own
  node in the contact graph; calibrated probes; no broader grants than configured
  ([guide](/docs/authority), [ADR-0015](/docs/adr/0015-broker-credentials-below-the-model-and-prove-every-revocation))
- [x] Cascading revocation: the fence's requests queued durably by the guard, revoked parents first
  across the whole batch with the broker's own authority, derived credentials included, and counted
  only when a probe sees each one dead; zombie windows measured
- [x] Receipts that verify offline: chain, signature, closure, batch order, INV-1, the incident's cause
  and how each revocation ended, from the log alone (`sanitaire broker receipt verify`,
  [ADR-0024](/docs/adr/0024-say-only-what-was-proven-about-a-revocation-and-finish-every-one))
- [x] Every revocation is finished or reported open on the current backends: tested against OpenBao and
  GitHub App mocks that revoke slowly, never or do not answer, and in CI against a real OpenBao server.
  A request the queue lost or an ended session left is finished by a later session's hooks
- [x] MCP stdio launcher: the environment withheld, credentials issued at spawn for a session two
  sources agree on, every call gated, fresh credentials through restarts, once the session is clean or
  before they expire; tested end to end in Claude Code 2.1.283 before renewal was added
  ([guide](/docs/authority#mcp-servers), [ADR-0016](/docs/adr/0016-launch-mcp-servers-with-a-withheld-environment-and-session-bound-credentials))
- [ ] A git credential helper behind the launcher
- [ ] AWS STS (per-session deny, and a probe the session's policy allows) and 1Password backends
- [x] Delegation tokens on every delegation edge: Biscuit chains whose hops kernels co-sign with
  the delegator's compartment, combined by the verifier so authority only narrows; the gate's
  `outside-delegation` rule; revocation by block, with quarantine ending what an agent handed on;
  SPIFFE IDs validated and trust domains bound to kernel keys; RFC 8693 `act` chains on every grant
  and in OpenBao's token metadata, and token exchange (`sanitaire broker exchange`)
  ([ADR-0017](/docs/adr/0017-delegate-authority-as-biscuit-chains-the-verifier-combines))
- [x] Streamable-HTTP gateway and the AuthZEN decision API: callers prove a SPIFFE identity
  (X.509-SVID over mutual TLS or JWT-SVID); one contact graph for every caller, so exposure crosses
  agents through stateful servers; `tools/list` filtered and refusals as tool errors; both MCP eras,
  with legacy sessions, MRTR request state and tasks bound to their caller; the gateway's own
  upstream credential, never the caller's; AuthZEN 1.0 over the same kernel
  ([guide](/docs/gateway), [ADR-0018](/docs/adr/0018-gate-mcp-over-http-for-spiffe-callers-in-one-contact-graph))
- [x] agentgateway and ContextForge plugins: one contract for every enforcement point (an enforced
  AuthZEN evaluation before each call, recording what it writes and, for points that cannot see
  every answer, what it returns; a report of the answer after it), each enforcement point held to
  the agents it fronts; `sanitaire agentgateway`, an ExtMcp processor, and `sanitaire-contextforge`,
  a native plugin, both refusing on any failure ([guide](/docs/plugins),
  [ADR-0020](/docs/adr/0020-make-agentgateway-and-contextforge-enforcement-points-of-one-decision-contract))
- [x] Credentials issued per caller through the gateway, and the RFC 8693 exchange over HTTP: the
  broker issues and revokes through a ledger interface that guard sessions and the gateway both
  implement; each caller's credential is presented upstream on its requests only, and revoked with
  probes and a receipt once it is fenced; `/oauth2/token` for listed credentials
  ([guide](/docs/gateway#credentials-per-caller),
  [ADR-0019](/docs/adr/0019-issue-gateway-credentials-per-caller-through-the-brokers-ledger))
- [x] Typed declassification and value-level authority binding: low-capacity types (boolean,
  `one_of`, bounded integers, dates, versions, whole-string patterns) that operators declare per
  sink argument and the kernel checks on the value itself; values a principal binds in its signed
  delegation, which no hop can add to and narrowing narrows; every acceptance an endorsement of one
  decision; references exact or absent ([ADR-0021](/docs/adr/0021-declassify-by-type-and-bind-authority-to-values-the-principal-names))
- [x] The AgentDojo utility delta against agent-level taint, in the worst case: labels at the
  agent, as a gateway's, finish 46 of 97 benign tasks. The principal's bindings and one declared
  type, checked by the kernel, recover 8, each through a value the request states, for 3 more of
  609 attacks, each sent to someone the user named. Value-level labels in the adapter recover 10
  more, 8 of them by trusting ids from untrusted results, for 24 more attacks
  ([evaluation](/docs/eval#the-utility-delta-against-agent-level-taint))
- [x] Measured on MCPHunt: its 3,615 published traces replayed through the gateway's AuthZEN API.
  The credential scanner cuts policy-violating propagation from 26.0% to 20.4%, interrupting 0.3%
  of clean runs; declaring the servers secret stops all of it but interrupts 96% of clean runs.
  Value-level confidentiality would close the gap and is not built
  ([evaluation](/docs/eval#mcphunt-replay))

## How we measure progress

The scoreboard is containment, not attack-success rates alone:
- time-to-containment;
- collateral quarantine rate;
- revocation completeness;
- recovery fidelity;
- utility under attack, measured by topology.

These are defined in the Arena (Phase 9).
