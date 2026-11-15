---
title: "ADR-0002: One Rust kernel with Python, Node and WebAssembly bindings"
description: The security-critical kernel is written once in Rust and embedded everywhere it runs.
---

**Status:** accepted · 2026-11-14

## Context
The kernel parses untrusted inputs (provenance tokens, policies, events) and decides on access to
credentials, so a memory-safety bug in it is a security bug. It must run in four places:
- inside Python agent processes (most agent frameworks);
- inside Node processes (Mastra, the AI SDK, OpenAI Agents JS);
- in the browser (the playground and in-browser proof verification);
- in the server.

It must decide in microseconds so that gating every tool call is affordable.

## Decision
Write the kernel in Rust (edition 2024, toolchain pinned in `rust-toolchain.toml`) and ship:
- PyO3/maturin bindings, designed for free-threaded Python;
- napi-rs v3 bindings for both native Node and WebAssembly from one codebase;
- browser WebAssembly.

Release the bindings in lockstep with the core.

## Consequences
- One implementation of the semantics. Behavior cannot drift between languages, and the same
  conformance suite runs in every runtime.
- It fits the ecosystem we build on, which is Rust: Cedar, Biscuit, `rmcp` and agentgateway.
- C++ was rejected: it adds memory-safety risk with no benefit for this component.
- Costs: a larger release matrix (wheels per platform), Rust as a contributor prerequisite for kernel
  work, and binding drift if releases are not kept in lockstep. Python's `biscuit-python` lagging its
  crate is a cautionary example.
