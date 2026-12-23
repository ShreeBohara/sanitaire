---
title: TLA+ model of the cascade
description: A bounded TLA+ model of exposure, the fence rule, the gate, the containment cascade, verified revocation and release — model-checked with TLC, with non-vacuity witnesses.
---

`SanitaireCascade.tla` models §4 and §6–§9 of [Semantics v0.1](../semantics/semantics-v0.1.md):
- exposure;
- the fence rule;
- the credential gate and the trifecta;
- the containment cascade over causally ordered (time-respecting) reachability;
- revocation applied parents first and verified by probes;
- release.

`MCSanitaireCascade.tla` instantiates it with three agents and three credentials: a low-sensitivity
CI grant, a high-sensitivity publish token derived from it, and a high-sensitivity root deploy key.

## Run it

```bash
just tla
just tla-witnesses
```

`just tla` checks the invariants and temporal properties. `just tla-witnesses` guards against vacuity:
it proves that the interesting states are reachable.

`just tla-setup` downloads TLA+ tools v1.7.4 and verifies the jar's SHA-256 before anything runs.

## What it checks

| Property | Kind | Semantics |
|---|---|---|
| `TypeOK` | invariant | — |
| `FenceHolds` | invariant | INV-1: no node in E, I or Q holds a live high-sensitivity credential |
| `NoLiveRevokedCredential` | invariant | INV-2 (part): a revoked credential is never live |
| `BoundedCollateral` | invariant | INV-3: during containment, every quarantined node is in the causally reachable outbreak |
| `NoUnexposedQuarantined` | invariant | INV-3: a node that was never exposed is never quarantined |
| `RevocationClosed` | invariant | INV-4: the revoked set is closed under derivation |
| `VerifiedBeforeContained` | invariant | INV-5: containment completes only with every revocation verified |
| `MonotoneExposure` | action property | INV-6: exposure never reverts within an episode |
| `CascadeCompletes` | liveness | LIVE-1: with fair actuators and probes, every cascade completes |

## Results

Run on 2026-11-14 with TLC 2.19 (11 workers):

| Check | Result |
|---|---|
| `just tla` | **1,040,230 states generated, 707,056 distinct, graph depth 17**. No invariant violated; both temporal properties hold; about 30 s. |
| `just tla-witnesses` | All five witnesses are reachable |

The witnesses, each confirmed by a concrete trace:
- a cascade starts and completes;
- a quarantined agent is released;
- a derived token's revocation is verified;
- an exposed agent outside the outbreak is spared;
- an agent exposed only through delegation is quarantined.

## Why the witnesses exist: a bug they caught

The first version of the model passed every invariant, and it was wrong.

- **What was wrong:** the only high-sensitivity credential was *derived*, and the `Request` action
  only issues *root* credentials. No path existed for an exposed agent to reach for sensitive
  authority, so the cascade never ran and the cascade invariants held vacuously.
- **How it was caught:** the `ReachesContainment` witness.
- **The fix:** minting high-sensitivity authority while exposed is itself a trifecta trigger. This
  went into the model (`Derive`) and into the semantics (§6.4, "delegating authority is itself a
  sensitive sink for the delegator").

The lesson is kept as a CI gate: any invariant that matters must have a witness proving that the
states it constrains are reachable.

## What the model abstracts

| Modeled | Abstracted |
|---|---|
| Agent-level exposure (S/E/I/Q/R) | Value-level labels (P4) and endorsements (§5.3) |
| Causally ordered (time-respecting) reachability over delegation edges | Non-agent nodes (memory, caches, artifacts) |
| One incident per behavior | Concurrent incidents, re-exposure after release |
| Fair actuators and probes | Actuator failure, escalation, probe retries |
| Parents-first revocation, derivation closure | Edge-level revocation in multi-parent graphs |
| — | Human approval, quorum and the cascade budget |
| — | Provenance tokens across kernels |

These are the targets for v0.2 of the model. The composition result across agents is Phase 9.
