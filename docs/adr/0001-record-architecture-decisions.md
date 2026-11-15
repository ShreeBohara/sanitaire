---
title: "ADR-0001: Record architecture decisions"
description: Significant decisions are recorded as short, numbered ADRs in docs/adr.
---

**Status:** accepted · 2026-11-14

## Context
Sanitaire is a security boundary. Reviewers, contributors and future maintainers need to know
not just what the design is, but why it was chosen and what was rejected.

## Decision
Record each significant decision as an Architecture Decision Record in `docs/adr/NNNN-title.md`,
using the sections Status, Context, Decision and Consequences. An ADR is never edited after it is
accepted, except for its status. A changed decision gets a new ADR that supersedes the old one.

## Consequences
- Decisions are reviewable in pull requests alongside the code they shape.
- The semantics (`specs/semantics`) holds *what* the system guarantees; ADRs hold *why* it is built
  the way it is.
