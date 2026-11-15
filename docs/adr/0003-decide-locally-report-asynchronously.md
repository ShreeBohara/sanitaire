---
title: "ADR-0003: Decide locally, report asynchronously"
description: Gate decisions are made in-process; events stream to the control plane without blocking.
---

**Status:** accepted · 2026-11-14

## Context
A gate that calls a remote service on every tool call adds latency and a dependency whose outage
either stalls every agent or silently disables protection. Envoy-style data planes solve the same
problem by evaluating locally against configuration pushed from a control plane.

## Decision
The kernel embedded in each agent process makes every decision locally, from local facts plus the
provenance tokens attached to incoming data. Events stream to the control plane asynchronously.
Policies are pushed from the control plane, versioned, and checked so that updates only narrow
permissions.

If the control plane is unreachable:
- the kernel keeps deciding;
- high-sensitivity sinks fail closed whenever provenance is missing or cannot be verified (§6.5).

## Consequences
- Decision latency is a local function call, with no network round trip.
- Containment, which needs a global view (§7), is driven by the control plane, but every kernel
  enforces the fence and the gate on its own.
- Cross-process causality needs explicit timestamps (ADR-0005), and labels must travel with the data
  (ADR-0004).
