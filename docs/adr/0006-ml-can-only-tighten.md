---
title: "ADR-0006: Machine learning can only tighten"
description: Learned signals may escalate, prioritize or scope containment; they never clear provenance or grant authority.
---

**Status:** accepted · 2026-11-14

## Context
Learned detectors are useful for triage. Graph models such as CASPIAN attribute patient zero with
high accuracy (arXiv:2605.19240). But they are probabilistic, and adaptive attackers break published
defenses at high rates: "The Attacker Moves Second" (arXiv:2510.09023) broke 12 of them, most at
more than 90% success. A security boundary cannot depend on them.

## Decision
No model output, from an LLM or from Radar (Phase 10), may:
- lower a node's compartment;
- raise a label's integrity;
- turn a deny into an allow;
- grant authority.

Learned signals may only:
- propose an E → I transition, backed by recorded evidence;
- raise priority;
- choose a stricter rung on the containment ladder;
- supply criticality weights for the cut, within the bounds of §7.1.

## Consequences
- The deterministic guarantees in §11 hold whatever any model does (G1).
- ML is still valuable: it makes people faster, scopes containment, and forecasts spread.
- Evaluation must show that Radar improves triage without changing any deterministic decision
  (Phase 10 definition of done).
