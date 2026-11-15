---
title: "ADR-0012: Verify fast engines against executable specifications"
description: The incremental exposure engine is checked against Datalog; the Cedar baseline is checked against a direct statement of the sink rule.
---

**Status:** accepted · 2026-11-15

## Context
The two engines at the heart of the kernel are optimized, and optimized code drifts from its
specification:
- exposure is maintained incrementally, with edges arriving in any order and per-epoch state;
- the sink rule is encoded as Cedar policies, where a subtle condition can quietly change a verdict.

ADR-0008 accepted the cost of keeping two kinds of logic consistent.

## Decision
Keep a short, obviously correct statement of each rule beside the fast version, and test that they
agree:
- **Exposure:** a two-rule Datalog program (`ascent`, test-only) restates §5.2. Property tests
  generate random temporal graphs, with epochs and random insertion orders, and require the
  incremental engine, a single time-ordered pass and the Datalog program to produce identical
  exposure.
- **Sink rule:** `reference_verdict` states §6.2 directly in Rust. Because the gate's input space is
  finite (240 fact combinations), a test compares Cedar with it on every input. That is a
  proof by exhaustion, not a sample.
- **Non-vacuity:** as with the TLA+ witnesses, tests check that random inputs really reach the states
  the invariants talk about.

## Consequences
- The Datalog engine is a dev-dependency; it never ships in the kernel.
- A change to either rule must update both statements, or the tests fail.
- The narrowing check for policy updates is exhaustive for the same reason the gate is, and is
  complete as long as entities carry no attributes or hierarchy (see the kernel guide).
