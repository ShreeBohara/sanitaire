---
title: "ADR-0005: Causal time with hybrid logical clocks"
description: Every edge and event carries an HLC timestamp so exposure follows causal order across machines.
---

**Status:** accepted · 2026-11-14

## Context
Exposure must travel only along causally ordered (time-respecting) paths (§2.3). If agent A
delegated to B *before* A was exposed, B is not exposed through A.

Wall clocks drift across machines, and round-based graph defenses degrade badly in asynchronous
systems: AcMAS (arXiv:2607.06807) reports baseline F1 falling to 0.38.

## Decision
Every event and every provenance token carries a hybrid logical clock timestamp
`(wall_ms, logical, node)` (Kulkarni et al., 2014). Reachability for the outbreak is computed over
these timestamps, never over arrival order or rounds.

## Consequences
- Contact tracing is correct across processes without synchronized clocks, while timestamps stay
  close to wall time for humans reading the evidence.
- Every kernel must maintain and propagate an HLC; receivers advance theirs on every token they
  accept.
- The TLA+ model encodes the rule as edges carrying exposure only from senders that were exposed at
  edge time, and reachability that respects edge timestamps.
