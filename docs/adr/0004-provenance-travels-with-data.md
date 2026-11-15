---
title: "ADR-0004: Provenance travels with the data, as signed Biscuit tokens"
description: Labels cross process and protocol boundaries in append-only, co-signed Biscuit tokens.
---

**Status:** accepted · 2026-11-14

## Context
In a multi-agent system, data moves between processes over MCP, A2A and HTTP. Prior work shows
that single-agent guarantees break at these boundaries: in *Can CaMeLs Talk?* (arXiv:2610.05640),
untrusted data is treated as trusted at the next agent.

A label carried as plain metadata can be stripped or forged by a compromised agent. None of MCP
2026-07-28, A2A v1.0, OpenTelemetry or the IETF AIMS draft defines a provenance field.

## Decision
Carry labels in Biscuit tokens.
- Blocks are append-only and can only attenuate, so a label can be added but never removed.
- The sending kernel co-signs label facts as a third-party block, so an agent cannot forge them.
- Datalog `reject if` checks express sink rules.
- Block signatures double as revocation IDs.
- Tokens carry the sender's HLC timestamp (ADR-0005).

The carriers will be an MCP `_meta` key, a *required* A2A extension (so a peer that cannot honor it
fails closed), an HTTP header, and OpenTelemetry baggage/attributes. These are specified in Phase 6.

## Consequences
- On a provenance channel, a missing or invalid token means untrusted (§5.4).
- Biscuits are bearer tokens unless bound to a key, and they grow with every hop. Proof-of-possession
  binding and size limits are design work for Phase 4.
- The format is published as an open specification so other tools can interoperate.
