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

**Status: pre-alpha, Phase 1 of 10 (foundations).** The semantics, threat model and roadmap are
published first so the design can be reviewed before the kernel lands.

## Start here

| Read | For |
|---|---|
| [Semantics v0.1](/docs/specs/semantics/semantics-v0.1) | The precise model: SEIQR compartments, labels, gates, cascade, revocation, recovery |
| [TLA+ model](/docs/specs/tla) | The cascade-and-revocation protocol, model-checked with TLC |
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
