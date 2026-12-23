---
title: Sanitaire
description: Security for AI coding agents. Once an agent has read untrusted content, Sanitaire withholds credentials and risky actions, revokes what it issued, and proves what was revoked.
---

> **Assume the injection lands. Withhold, revoke, prove.**

Sanitaire is an open-source security tool for AI coding agents. It keeps track of what each agent has
read. Once an agent has read untrusted content, Sanitaire withholds credentials and risky actions from
it, and revokes the sensitive credentials it had issued to it. Then it checks whether each revoked
credential still works. Once every revocation has ended, a signed receipt says which ones are proven
dead and which are not.

Containment across many agents, and recovery, are planned but not built yet.

**Status: pre-alpha, Phases 3 and 4 of 10 (coding agents and CI; the authority plane).** The semantics, TLA+ model and threat
model came first so the design could be reviewed before code; the Rust kernel and its Python and
Node bindings implement what is built so far.

## Start here

| Read | For |
|---|---|
| [Install](install.md) | The program for your system, and how to check who built it |
| [Semantics v0.1](/docs/specs/semantics/semantics-v0.1) | The precise model: SEIQR compartments, labels, gates, cascade, revocation, recovery |
| [TLA+ model](/docs/specs/tla) | The cascade-and-revocation protocol, model-checked with TLC |
| [The kernel](/docs/kernel) | How decisions are made, what is guaranteed, how it is verified, how fast it is; typed declassification and values a principal binds |
| [sanitaire scan](/docs/scan) | Attack paths for AI agents in CI and agent configurations, with the rule reference |
| [sanitaire guard](/docs/guard) | A provenance guard for Claude Code: after an untrusted read, high-impact actions need approval |
| [The authority plane](/docs/authority) | The broker, the MCP launcher and delegation: credentials issued only to clean agents and handed to servers below the model, revoked with everything derived from them, and probed to see which are dead; authority handed on as delegation chains that only narrow, carried as RFC 8693 `act` claims |
| [sanitaire gateway](/docs/gateway) | MCP over HTTP for agents that prove a SPIFFE identity: every call a gate decision in one contact graph shared by all agents, each agent's own credentials, the sensitive ones revoked and probed when it is fenced, server handles bound to their caller, and the same decisions through the AuthZEN API |
| [Gateway plugins](/docs/plugins) | agentgateway and ContextForge as enforcement points of the gateway: every MCP call they relay a decision in the same contact graph, every answer recorded before the caller sees it, every failure a refusal |
| [Incident replays](/docs/replays) | Clinejection, PocketOS and two MCP leaks in containers, with and without the guard |
| [Evaluation](/docs/eval) | The coding false-block suite, and Sanitaire as an AgentDojo defense |
| [Threat model](/docs/threat-model) | Assets, adversaries, trust boundaries, STRIDE, attack trees |
| [Control crosswalk](/docs/control-crosswalk) | Mapping to OWASP Agentic Top 10 2026, MITRE ATLAS, NIST and more |
| [Architecture decisions](/docs/adr) | Why Rust, why local decisions, why Biscuit, Cedar and HLC |
| [Roadmap](/docs/roadmap) | The ten phases |

## The five verbs

| Verb | What it means | Today |
|---|---|---|
| **Map** | Find paths from untrusted input to authority before deploy | `sanitaire scan` |
| **Gate** | Condition authority on provenance at runtime | The guard, the broker, the launcher and the gateway |
| **Contain** | Stop an outbreak across agents, tools, memory and CI | Planned (Phase 5) |
| **Recover** | Revoke what was issued, repair and release | Revocation works, and a person can release an agent; the rest is planned (Phase 5) |
| **Prove** | Signed receipts | Receipts for revocations |
