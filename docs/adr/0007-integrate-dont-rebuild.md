---
title: "ADR-0007: Integrate commodity layers instead of rebuilding them"
description: Sanitaire builds provenance-gated authority and containment; it integrates classifiers, gateways, identity providers, policy engines and sandboxes.
---

**Status:** accepted · 2026-11-14

## Context
By late 2026, most individual parts of an agent-security stack have strong incumbents:
- **injection classifiers:** consolidated into platform vendors through acquisitions;
- **per-identity kill switches:** Entra Agent ID, Okta, AgentCore Identity;
- **per-call policy:** AgentCore Policy on Cedar, agentgateway;
- **MCP gateways:** agentgateway, IBM ContextForge, Docker;
- **sandboxes:** Vercel, E2B, Cloudflare, microsandbox;
- **signed audit logs:** Pipelock, Microsoft's Agent Governance Toolkit.

As of December 2026, we found no one, commercial or open source, who ships the combination of
taint-conditioned credential issuance, cascading verified revocation along delegation and
shared-resource edges, and recovery.

## Decision
Build the parts we found nowhere else: the provenance kernel, the gate, containment with verified
revocation, recovery, and the containment benchmark. Integrate everything else behind narrow
interfaces:

| Layer | How it's integrated | Examples |
|---|---|---|
| Classifiers | optional signals | — |
| MCP gateways | plugins | agentgateway, ContextForge |
| Identity providers | actuators | Okta deactivate, Entra disable |
| Policy | embedded Cedar | — |
| Secret stores | backends | OpenBao, AWS STS, GitHub Apps, 1Password |
| Sandboxes | actuators | — |

## Consequences
- Effort goes into the novel core, and the project interoperates instead of competing.
- Every external dependency sits behind a trait with a documented fallback. Daytona went
  closed-source in June 2026; 1Password's agent broker is still beta.
- Sanitaire ships a thin MCP launcher and gateway of its own only where no integration point exists,
  for example withholding secrets from stdio servers at spawn.
