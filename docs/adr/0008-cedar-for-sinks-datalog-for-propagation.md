---
title: "ADR-0008: Cedar for sink decisions, Datalog-style propagation in the kernel"
description: Cedar decides every sink with label and graph facts as context; reachability and label propagation are computed by the kernel.
---

**Status:** accepted · 2026-11-14

## Context
Two kinds of logic are involved:
- **Per-request sink decisions:** may this subject perform this action on this resource, given these
  labels?
- **Propagation:** a reachability fixpoint. B becomes exposed when an exposed A delegates to it.

Cedar is default-deny and analyzable, its semantics are formally verified in Lean
(arXiv:2407.01688), it joined the CNCF Sandbox in January 2026, and it powers AgentCore Policy. But
it is deliberately non-recursive.

## Decision
- **Sink decisions:** Cedar policies evaluated by the embedded `cedar-policy` crate. Compartments,
  labels and graph facts are passed as entities and context, behind an AuthZEN-shaped request.
- **Propagation:** label propagation and time-respecting reachability are computed incrementally in
  the Rust kernel with a Datalog-style fixpoint, and the results are fed to Cedar as context.
- **Policy updates:** checked with Cedar's analysis tooling so they only narrow permissions; an update
  that widens them requires principal approval.
- **Defaults:** derived from tool schemas and annotations (FIDES-style), never from model-written
  policy. CapLite (arXiv:2611.17115) found model-written policies admitting attacks on 11–14 of 15
  models.

## Consequences
- Sink rules stay declarative, reviewable and analyzable. Propagation stays fast and exact.
- Two engines to keep consistent, mitigated by one conformance suite over both.
