---
title: Control crosswalk
description: How Sanitaire's controls map to the OWASP Agentic and LLM Top 10 (2026), MITRE ATLAS v2026.10, the OWASP Agent Control Standard, NIST, CoSAI and the EU AI Act.
---

**Status:** v0.1 (2026-11-14), corrected 2026-12-22.

This table states *intent*. Every "covered" claim will be backed by adversarial results in the
Arena (Phase 9), not by this mapping. ATLAS entries use technique and mitigation **names** as of
v2026.10. Identifiers will be added from `mitre-atlas/atlas-data` when the mapping is automated.

**C6, C8, C10 and C12 are planned (Phase 5), not built.** Read them that way wherever a table names
them. Two small parts exist: the guard remembers which project files an exposed session wrote, and a
person can release an agent.

## Controls

| # | Control | Semantics | Phase |
|---|---|---|---|
| C1 | Provenance labels and SEIQR exposure tracking | §4, §5 | 2 |
| C2 | Fence rule and tool visibility | §4.3, §6.3 | 2–4 |
| C3 | Gate: sink rule over authority-bearing arguments | §6.2 | 2, 4 |
| C4 | Credentials issued below the model, conditioned on provenance | §6.4 | 4 |
| C5 | Delegation as a sensitive sink; co-signed provenance tokens on every edge | §5.4, §6.4 | 4, 6 |
| C6 | Write-time labels for memory, files, caches and artifacts | §5.2 P5 | 5 |
| C7 | Scoped endorsement; approvals bound to the action hash | §5.3 | 4 |
| C8 | Containment ladder with bounded collateral | §7 | 5 |
| C9 | Cascading, verified revocation (derivation closure and probes) | §8 | 4 |
| C10 | Recovery with release criteria and relapse watch | §9 | 5 |
| C11 | Hash-chained evidence, signed checkpoints and receipts | §10 | 2, 7 |
| C12 | Quarantine abuse resistance (cascade budget, quorum, signed labels) | §7.2 | 5 |
| C13 | Supply-chain hardening of Sanitaire itself | — | 1, 10 |
| C14 | Pre-deploy attack-path analysis (`sanitaire scan`) | — | 3 |

## OWASP Top 10 for Agentic Applications (2026)

| Risk | Coverage | Controls |
|---|---|---|
| ASI01 Agent Goal Hijack | **Partial.** Sanitaire limits what a hijacked agent can do; it does not prevent the hijack itself. Containing one that spreads is planned | C1, C3, C8 |
| ASI02 Tool Misuse and Exploitation | **Covered** for the high-sensitivity calls it recognizes | C2, C3, C7 |
| ASI03 Identity and Privilege Abuse | **Partial**: covers the credentials the broker issues, not those that `git`, `gh` and other commands already use | C4, C5, C9 |
| ASI04 Agentic Supply Chain Vulnerabilities | **Partial**: untrusted-by-default tools, `scan` of MCP configs, own supply chain | C13, C14 |
| ASI05 Unexpected Code Execution (RCE) | **Planned**: sandbox actuators that contain the blast radius. Executing code safely is out of scope | C8 |
| ASI06 Memory & Context Poisoning | **Planned**: labels on memory, caches and artifacts, against laundering through storage | C6 |
| ASI07 Insecure Inter-Agent Communication | **Partial**: delegations carry co-signed provenance; an extension for A2A messages is planned (Phase 6). Message confidentiality relies on the transport | C5 |
| ASI08 Cascading Failures | **Planned**: containment across agents, and recovery. Revoking the sensitive credentials the broker issued, with everything derived from them, works today | C8, C9, C10 |
| ASI09 Human-Agent Trust Exploitation | **Partial**: rare, hash-bound approvals | C7 |
| ASI10 Rogue Agents | **Planned**: containing one. The evidence log works today | C8, C11 |

## OWASP Top 10 for LLM Applications (2026)

| Risk | Relevance | Controls |
|---|---|---|
| LLM01 Prompt Injection | Assume it succeeds; limit the consequences | C1–C3, C8 |
| LLM02 Sensitive Information Disclosure | Confidentiality rule; credentials issued below the model | C3, C4 |
| LLM03 Excessive Agency | Fence, gate and delegation rules | C2, C3, C5 |
| LLM04 Supply Chain | Own supply chain; untrusted-by-default tools | C13, C14 |
| LLM05 Data and Model Poisoning | Out of scope (model level) | — |
| LLM06 Unbounded Consumption | Out of scope | — |
| LLM07 Misinformation | Out of scope | — |
| LLM08 Hidden Context Exposure | Labels on retrieved documents and tool responses; labels on memory are planned | C1, C6 |
| LLM09 Vector and Embedding Weaknesses | Planned: write-time labels on vector stores | C6 |
| LLM10 Improper Output Handling | Outputs of exposed agents are untrusted at every sink | C1, C3 |

## MITRE ATLAS (v2026.10)

| Technique or mitigation | Controls |
|---|---|
| LLM Prompt Propagation (technique) | C1, C5, C8 |
| AI Agent Tool Poisoning (technique) | C2, C14 |
| AI Agent Tool Credential Harvesting (technique) | C4, C9 |
| AI Agent Authority Expansion Controls (mitigation) | C3, C5 |
| AI Agent Scope Drift Detection (mitigation) | C1, C8 |
| AI Agent External Resource Lifecycle Management (mitigation) | C9, C10 |

## Other frameworks

| Framework | Mapping |
|---|---|
| OWASP Agent Control Standard v0.1 | Runtime enforcement (C2, C3); OpenTelemetry/OCSF event tracing (C11, Phase 7 exports); Agent Bill of Materials (C14 output) |
| NIST NCCoE agent identity and authorization concept paper (2026-02-05) | Multi-hop delegation (C5); tamper-evident, non-repudiable logs (C11) |
| CoSAI Agentic IAM v1.0 (2026-03-20); CoSAI MCP security (Jan 2026) | Short-lived, scoped credentials (C4, C9); MCP authorization and tool trust (C2, C5) |
| EU AI Act, Art. 12 (record-keeping) and Art. 15 (accuracy, robustness, cybersecurity) | Evidence, receipts and revocation (C9, C11); containment and recovery (C8, C10) are planned. High-risk obligations apply from 2027-12-02 and 2028-08-02 |
