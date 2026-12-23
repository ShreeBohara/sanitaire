---
title: Sanitaire
description: Containment for AI agent swarms — provenance-gated authority, verified cascading revocation, and recovery.
---

> **Assume the injection lands. Contain the outbreak. Prove it's over.**

Sanitaire is an open-source containment layer for AI agent swarms. It tracks where data came
from as it moves between agents, tools, memory and CI. It withholds authority (credentials,
sensitive tools) from anything exposed to untrusted input. When a prompt injection lands anyway,
it revokes the derived authority everywhere the exposure spread, verifies the revocation took
effect, and recovers the swarm, leaving signed containment receipts.

**Status: pre-alpha, Phases 3 and 4 of 10 (coding agents and CI; the authority plane).** The semantics, TLA+ model and threat
model came first so the design could be reviewed before code; the Rust kernel and its Python and
Node bindings now implement them.

## Start here

| Read | For |
|---|---|
| [Install](install.md) | The program for your system, and how to check who built it |
| [Semantics v0.1](/docs/specs/semantics/semantics-v0.1) | The precise model: SEIQR compartments, labels, gates, cascade, revocation, recovery |
| [TLA+ model](/docs/specs/tla) | The cascade-and-revocation protocol, model-checked with TLC |
| [The kernel](/docs/kernel) | How decisions are made, what is guaranteed, how it is verified, how fast it is; typed declassification and values a principal binds |
| [sanitaire scan](/docs/scan) | Attack paths for AI agents in CI and agent configurations, with the rule reference |
| [sanitaire guard](/docs/guard) | A provenance guard for Claude Code: after an untrusted read, high-impact actions need approval |
| [The authority plane](/docs/authority) | The broker, the MCP launcher and delegation: credentials issued only to clean agents and handed to servers below the model, revoked with everything derived from them, proven dead by probes; authority handed on as delegation chains that only narrow, carried as RFC 8693 `act` claims |
| [sanitaire gateway](/docs/gateway) | MCP over HTTP for agents that prove a SPIFFE identity: every call a gate decision in one contact graph shared by all agents, each agent's own credentials revoked with proof when it is fenced, server handles bound to their caller, and the same decisions through the AuthZEN API |
| [Gateway plugins](/docs/plugins) | agentgateway and ContextForge as enforcement points of the gateway: every MCP call they relay a decision in the same contact graph, every answer recorded before the caller sees it, every failure a refusal |
| [Incident replays](/docs/replays) | Clinejection, PocketOS and two MCP leaks in containers, with and without the guard |
| [Evaluation](/docs/eval) | The coding false-block suite, and Sanitaire as an AgentDojo defense |
| [Threat model](/docs/threat-model) | Assets, adversaries, trust boundaries, STRIDE, attack trees |
| [Control crosswalk](/docs/control-crosswalk) | Mapping to OWASP Agentic Top 10 2026, MITRE ATLAS, NIST and more |
| [Architecture decisions](/docs/adr) | Why Rust, why local decisions, why Biscuit, Cedar and HLC |
| [Roadmap](/docs/roadmap) | The ten phases |

## The five verbs

| Verb | What it does |
|---|---|
| **Map** | Find paths from untrusted input to authority before deploy |
| **Gate** | Condition authority on provenance at runtime |
| **Contain** | Epidemic control across agents, tools, memory and CI |
| **Recover** | Verified revocation, remediation and release |
| **Prove** | Signed containment receipts |
