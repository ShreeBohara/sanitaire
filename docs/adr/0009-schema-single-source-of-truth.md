---
title: "ADR-0009: One schema source of truth"
description: Rust types generate the JSON Schema, which generates TypeScript and Pydantic types; drift fails CI.
---

**Status:** accepted · 2026-11-14

## Context
The CORDON prototype mirrored its event contract by hand in Python and TypeScript, with only a
comment saying "keep these in sync". That fails silently.

## Decision
`crates/schema` holds the wire types. `just codegen` runs the pipeline:
1. Export JSON Schema (draft 2020-12, via schemars) to `schemas/`.
2. Export deterministic fixtures, one per wire type and event variant, to `fixtures/`.
3. Generate Pydantic v2 models (datamodel-code-generator).
4. Generate TypeScript types (json-schema-to-typescript, after removing the keywords schemars places
   next to `$ref`).

Tests in all three languages validate every fixture against the schema and round-trip it through the
native types. CI fails if any generated file is stale (`just codegen-check`), and the Rust tests
check the committed files too.

## Consequences
- One place to change a wire type. Field documentation flows into the generated TypeScript and Python.
- Generated files are committed so consumers need no Rust toolchain, and are marked
  `linguist-generated`.
- Wire types are strict (`additionalProperties: false`). Schema evolution goes through the `spec`
  version (§1).
