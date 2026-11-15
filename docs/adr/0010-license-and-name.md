---
title: "ADR-0010: Apache-2.0, and the name Sanitaire"
description: The project is Apache-2.0 licensed and named Sanitaire, after the cordon sanitaire.
---

**Status:** accepted · 2026-11-14

## Context
**License.** The project aims to be a vendor-neutral reference implementation that companies can
adopt and that incumbents can interoperate with.

**Name.** The prototype was called CORDON, which now collides in three ways:
- `cordon` is taken on PyPI, npm and crates.io;
- arXiv:2605.26754 uses "Cordon-MAS" and a "Cordon Principle" for compartmentalized RAG with an
  information-flow framing, the same research niche.

## Decision
- **License:** Apache-2.0. Permissive, with an explicit patent grant, and familiar to enterprise
  legal teams.
- **Name:** **Sanitaire**, from *cordon sanitaire*, the quarantine line drawn around an outbreak.
  This keeps the epidemiological lineage. As of 2026-11-14, `sanitaire` is free on PyPI, npm and
  crates.io.

## Consequences
- The origin story is preserved: CORDON (AGI House, June 2026) → Sanitaire.
- Related work cites Cordon-MAS explicitly, to avoid confusion.
- Before anything is published, the package names, GitHub organization and domain must be reserved
  by the maintainer.
