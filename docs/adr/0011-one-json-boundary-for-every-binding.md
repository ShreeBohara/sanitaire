---
title: "ADR-0011: One JSON boundary for every binding"
description: Bindings expose only "construct from JSON" and "handle JSON"; typed APIs are generated on top.
---

**Status:** accepted · 2026-11-15

## Context
The kernel must run in Python, Node and the browser (ADR-0002). Each binding is foreign-function
code, and foreign-function code is where memory-safety bugs, marshalling bugs and version drift
live. The more methods each binding wraps, the more of that code there is, three times over.

## Decision
Every binding exposes exactly two operations:
- construct a kernel from a JSON `KernelConfig`;
- `handle` a JSON `ApiRequest` and return a JSON `ApiResponse`.

Requests and responses are wire types in `crates/schema`, so they are covered by the JSON Schema
and by the generated Pydantic and TypeScript types (ADR-0009). The typed language APIs are small
wrappers over those generated types. Errors are responses (`"result": "error"`), never exceptions
or panics crossing the boundary.

## Consequences
- The binding crates are a few dozen lines each, with one lock and no unsafe code of their own.
- One conformance suite (`conformance/vectors`) drives every runtime with identical documents, and
  every runtime must reproduce the responses exactly.
- JSON costs a few microseconds per call. That is well inside the decision budget (a full decision
  is about 19 µs at p50, ADR-0002's target is under 100 µs at p99), and batching can be added later
  without changing the boundary.
