---
title: Threat model
description: Assets, adversaries, trust boundaries, assumptions, STRIDE analysis and attack trees for Sanitaire.
---

**Status:** v0.1 (2026-11-14). It is reviewed at the end of every roadmap phase and whenever a trust
boundary changes. Section references (§) point to [Semantics v0.1](../specs/semantics/semantics-v0.1.md).

## 1. System under analysis

```
 principal ──► agents ──► tools / MCP servers ──► external systems
                 │  ▲            │
         adapters│  │provenance  │ results (labeled)
                 ▼  │ tokens     ▼
             ┌──────────────── kernel (in-process) ────────────────┐
             │ labels · SEIQR · gate (Cedar) · Biscuit · evidence  │
             └──────┬───────────────────┬──────────────────┬───────┘
                    │ events (async)    │ issue / revoke   │ apply rung
                    ▼                   ▼                  ▼
              control plane      broker + secret      actuators
              (containment,      backends             (sandboxes, egress,
               receipts, UI)                           identity providers)
```

Components:
- **Kernel:** in each agent process.
- **Adapters:** framework hooks, the MCP gateway and launcher, and the A2A extension.
- **Broker:** with its secret backends.
- **Actuators.**
- **Control plane:** the server and the Observatory UI.
- **Sanitaire's own build and release pipeline.**

## 2. Assets

| # | Asset | Why it matters |
|---|---|---|
| A1 | Credentials and grants | The prize in nearly every 2026 agent incident (Clinejection, s1ngularity, Composio) |
| A2 | Systems reachable through tools | Production deploys, payments, repositories, packages |
| A3 | Confidential data | Must not reach exfiltration sinks |
| A4 | Integrity of evidence | Receipts must prove what was contained and when |
| A5 | Availability of the swarm | Containment must not become a denial-of-service lever |
| A6 | The policy set | Weakening it silently would disable the gate |
| A7 | Sanitaire's supply chain | Security tools are prime targets; the Trivy action and LiteLLM were both compromised in 2026 |

## 3. Adversaries

| # | Adversary | Capability |
|---|---|---|
| ADV1 | Content injector | Writes untrusted content agents will read: web pages, email, issues, pull requests, documents |
| ADV2 | Malicious or compromised tool or MCP server | Poisoned descriptions, malicious results, rug-pulls |
| ADV3 | Compromised agent | After exposure, fully controls the agent's reasoning and calls any visible tool with any arguments |
| ADV4 | Malicious peer agent (A2A) | Sends crafted tasks and messages; may present a validly signed card |
| ADV5 | Supply-chain attacker | Targets Sanitaire's dependencies, CI and release artifacts |
| ADV6 | Taint forger / quarantine abuser | Tries to forge labels or flood signals to trigger mass quarantine |
| ADV7 | Network attacker | Observes or alters traffic between components |

Out of scope:
- a malicious principal;
- an attacker with code execution in the kernel's own process;
- physical attacks;
- denial of service against upstream providers.

## 4. Trust boundaries

| # | Boundary | Rule |
|---|---|---|
| TB1 | Model ↔ kernel | **The model is untrusted.** Nothing the model says changes a label, a compartment or a decision (G1, ADR-0006) |
| TB2 | Kernel ↔ control plane | Authenticated, encrypted; the kernel keeps deciding if this link is down (ADR-0003) |
| TB3 | MCP and A2A protocol boundaries | Provenance tokens are verified; missing or invalid means untrusted (§5.4) |
| TB4 | Broker ↔ secret backends | The credentials the broker hands out are injected below the model and do not enter its context (§6.4). A clean session can still read a credential file itself |
| TB5 | Agent runtime ↔ operating system | Hooks are cooperative; OS isolation is the enforcement backstop |
| TB6 | Approval channel | Approvals are bound to a canonical hash of the resolved action (§5.3) |
| TB7 | Source ↔ CI/CD ↔ registries | Pinned actions, least-privilege tokens, signed provenance on releases |

## 5. Assumptions

| # | Assumption | If it fails |
|---|---|---|
| AS1 | OS isolation (sandbox, Landlock, network policy) holds | A compromised agent can bypass the hook layer: e.g., a shell command writing a file that a `Write` matcher never sees. This is why actuators exist |
| AS2 | The kernel process is intact | Out of scope |
| AS3 | Ed25519, SHA-256 and Biscuit's cryptography hold | Evidence and tokens can be forged |
| AS4 | Adapters intercept the declared seams | Observe-only seams (OpenAI `RunHooks`, provider-hosted tools) cannot enforce. Agents that can become exposed must not use them for high-sensitivity tools |
| AS5 | Integrity declarations in first-party tool manifests are honest | A lying first-party tool could launder data. Third-party tools default to untrusted |
| AS6 | Principals authenticate their channels | Spoofed principal input would be wrongly trusted |

## 6. STRIDE by component

| Component | Spoofing | Tampering | Repudiation | Information disclosure | Denial of service | Elevation of privilege |
|---|---|---|---|---|---|---|
| Kernel | Forged provenance tokens → co-signed third-party blocks, verified on receipt | Label stripping → append-only Biscuit | Unlogged decisions → every decision is an event | Secrets in context → injection below the model | Expensive policies → bounded evaluation, benchmarks | Model talks its way past the gate → TB1; gate is a pure function |
| Adapters / MCP gateway | Spoofed MCP client identity → an X.509-SVID or JWT-SVID verified against the bundle of the trust domain it names, never `_meta` or `clientInfo`; another gateway speaking for agents it does not front → per-client subject scopes | Altered tool results → labeled by the server's profile, untrusted by default; labels a server sets are stripped | Unattributed calls → every decision and flow is an event in the gateway's log | Credentials in stdio server env → launcher withholds at spawn; a caller's token never reaches a server | Gateway outage → kernel fails closed on high sinks; a log that cannot be written stops the gateway | Hooks bypassed by shell → OS isolation (AS1); a server handle presented by another caller → bound to the caller it was issued to |
| Broker | Impersonated requester → issuing is a gate decision in the requester's own ledger: its guard session, or the gateway's graph, where remote requesters prove a SPIFFE identity | Upstream credential overridden by client header (the ContextForge flaw) → never accept client-supplied upstream credentials | Unattributed issuance → each grant is a node with a `derives` edge and a decision in the holder's log | Broker breach leaks stored secrets (Composio) → short TTLs, accessors instead of secrets where possible, sealed, and erased once proven dead or a day after expiry | Backend slow or silent → revocation runs in a budget and is retried with growing waits that all sessions share; unverified revocations stay visible | Derived authority outliving its parent → derivation closure (§8.1), revoked and probed member by member |
| Actuators | Fake "succeeded" → outcomes recorded, revocations verified by probes | — | Unrecorded actions → `containment_action` events | Frozen state leaked → evidence store access control | Mass quarantine → cascade budget, quorum (§7.2) | Actuator credentials abused → least privilege per actuator |
| Control plane / UI | Session theft → OAuth, short sessions | Log rewritten → hash chain plus signed checkpoints, optional Rekor anchoring | Disputed incident → receipts (§10.3) | Evidence leaks secrets → secrets never logged; labels only | Event floods → rate limits, backpressure | Policy widened silently → narrowing check plus principal approval (§6.6) |
| CI/CD and releases | Compromised maintainer token → no long-lived tokens; packages come later, through OIDC trusted publishing | Poisoned cache or action → SHA-pinned actions, no PR cache writes, zizmor | Unsigned artifacts → Sigstore signatures, SLSA provenance | Secrets in logs → masked; no secrets in PR workflows | Runner abuse → concurrency limits | `pull_request_target` with untrusted checkout → forbidden |

## 7. Attack trees

**AT1: Exfiltrate a high-sensitivity credential (A1).**

| Path | Mitigation |
|---|---|
| (a) Inject → ask the agent to request it | Fence and gate deny; the request itself confirms T2 (§4.3, §6.2) |
| (b) Inject → get a healthy agent to request it on the attacker's behalf (confused deputy) | Delegation carries exposure (P3), so the healthy agent becomes exposed first |
| (c) Inject → read a credential at rest (`.npmrc`, `settings.local.json`, workspace token) | Credential files are high-sensitivity sinks; `scan` finds secrets at rest (Phase 3); OS isolation (AS1) |
| (d) Mint a derived credential while exposed | Delegation is a sensitive sink for the delegator (§6.4); model-checked (`Derive`) |
| (e) Use a credential that should have been revoked | Verified revocation and derivation closure (§8) |

**AT2: Evade containment by laundering provenance (A1, A2).**

| Path | Mitigation |
|---|---|
| (a) Summarize untrusted content and pass it on as "own words" | P3: everything an exposed agent produces is untrusted |
| (b) Write to memory, read it back later | P5: labels are stored with data at write time |
| (c) Route through a trusted-looking tool that echoes input | Echoing tools must declare outputs untrusted; third-party tools default to untrusted |
| (d) Fragment a request across turns (FragFuse) | Labels join across the context; refined mode applies only to authority-bearing arguments traced by deterministic data flow (P4) |

**AT3: Turn containment into denial of service (A5).**

| Path | Mitigation |
|---|---|
| (a) Forge taint on healthy agents | Labels are co-signed; forged tokens are rejected |
| (b) Trigger many trifectas cheaply | Hard rungs need deterministic T2 evidence; cascade budget plus quorum |
| (c) Exploit contagious blocking behavior (CORBA) | Containment is driven by recorded events, not by agent messages |

**AT4: Tamper with evidence (A4).** Rewriting, deleting or reordering entries breaks the hash chain or
a signed checkpoint. Anchoring checkpoints publicly (Rekor) defeats a compromised control plane.

**AT5: Compromise Sanitaire's own release (A7).**

| Path | Mitigation |
|---|---|
| Poison a dependency | Lockfiles; Dependabot's monthly updates, which wait a week after a release; review |
| Poison CI | SHA-pinned actions, zizmor, least privilege, no PR cache writes |
| Steal a publish token | No long-lived tokens exist; the first release has programs only, and packages come later, through OIDC trusted publishing |

**AT6: Get a guarded coding agent past `sanitaire guard` (A1).**

| Path | Mitigation |
|---|---|
| (a) Make the hook fail so Claude Code lets the call through | Every failure the guard catches denies with exit code 2; `onFailure: "block"` covers a missing or hung binary on Claude Code 2.1.295 and later; `doctor` warns on older versions |
| (b) Approve its own action | The hook denies agent commands that run `sanitaire guard approve` or open `sanitaire tui`, inside quoted scripts and git or gh aliases too, or that unset `CLAUDECODE`, including commands MCP tools run or type into a terminal; it holds terminal drivers (`script`, `expect`, `tmux send-keys`) for an exposed session. Approving refuses when `CLAUDECODE` is set, without a terminal, and in a terminal Claude Code or the Claude app started; the TUI also asks for a number shown only on screen. In a clean session, a process that detaches from Claude, or a terminal multiplexer the agent drives, can still reach a prompt: the sandbox, which keeps the agent out of the state directory, is the boundary |
| (c) Reuse an approval for a different action (Loopjacking) | Approvals are endorsements bound to the SHA-256 of the canonical action, including the content of scripts and manifests it runs, claimed once, and only for the sinks they covered |
| (d) Hide a sink in a shell command or a script | Pipelines, substitutions, `cd`, `bash -c`, `env -S`, literal `eval`, `find -exec`, here-documents, shell scripts that are run and `npm run` scripts are followed; `xargs`, git aliases and configuration that runs code, and code-injecting variables are opaque; running a file written after an untrusted read is held; OS isolation (AS1) |
| (e) Disable the hooks through the repository (`disableAllHooks`, settings edits) | Settings files are control files, held for an exposed session; `doctor` reports `disableAllHooks`; managed settings for enforcement |
| (f) Reset exposure by deleting or rewriting the session's state, or by feeding the hook a forged event (a `SessionStart` from `/clear` for its own session) | The hook denies agent commands that run `sanitaire guard hook`. Writing the state directly is stopped only by the sandbox (AS1); the guard documents the state directory to deny. A snapshot is authenticated, checked against the log entry it follows and a cache only; `status` requires it to match a full replay and reports a log cut back before it |
| (g) Widen the guard through the repository's `.sanitaire/guard.toml` | Only narrowing settings are read from a repository |
| (h) Disguise a URL so the guard sees an allowlisted or local host (`https://evil.example\@docs.rs/`) | A host URL parsers could disagree about (a backslash, whitespace, a control character, more than one `@`) is unknown: untrusted, not allowlisted, never local |
| (i) Name a path or command in a form the shell expands and the parser does not (`{git,push}`, `~/.ssh/(id_rsa\|x)`, `~/.[[:alpha:]]ws/*`, `find -L ~ -exec cat {} +`, `~/.AWS/credentials` on a case-insensitive file system) | Brace expansions, zsh globs and ksh extended globs become `*`, a computed command name is opaque, globs are matched with POSIX classes and without regard to case, paths are compared without regard to case, a `find` reads its starting points after its options and counts only name filters before its action and without operators, and a write to a path the guard cannot resolve could be a control file |

**AT7: Keep or obtain authority through the broker after exposure (A1).**

| Path | Mitigation |
|---|---|
| (a) Obtain a credential after reading untrusted content | Issuing is a `request_credential` decision in the holder's kernel (and `mint_credential` by the parent's holder for a derived one). The gate is asked before the credential is minted, and again with the session locked until the grant is recorded. One minted for a holder that became exposed in between is never handed out, and its revocation stays open until a probe shows it dead. Agents may not run `sanitaire broker issue`, which also refuses outside a terminal a person opened |
| (b) Keep a credential obtained while clean | The fence revokes every high-sensitivity credential the session held, with its closure, parents first, at the end of the call that exposed it. The request is written to the log and then to a queue. The log decides what is owed, so a hook killed between the two loses nothing: the session's next hook call, or the first of a later session, finds the request. What a session leaves unfinished, any later session's hooks retry. Residual: nothing runs in the background, so if no session and no `sanitaire broker verify` runs, the credential works until it expires |
| (c) Keep a derived credential working after its parent is revoked (GitHub has no token hierarchy) | The broker revokes and probes each member of the closure itself; the receipt verifier rejects a revoked set that is not closed under `derives` (INV-4) |
| (d) Make a revocation look done | It counts only when a probe sees the credential dead, and the probe must have seen it live at issue, so a probe that cannot tell the two apart refuses issuing. A `403`, an error or an expiry is not a death. Neither is any answer from a server other than the one recorded at issue, or from something in front of it that also refuses the broker's own control request. A credential that expired before any probe saw it dead is closed without proof and leaves the receipt incomplete. One a probe sees working is reported as working at once |
| (e) Forge or trim a receipt | The receipt carries the whole log under a signed checkpoint, and the same key signs the rest of the receipt, so none of it can be changed or taken from another receipt; the verifier recomputes closure, batch order, INV-1, the incident, its cause and each outcome from the entries, refuses a log with an event kind it does not know, and requires the guard's whole public key as a pin (an identifier alone is refused) |
| (f) Steal secrets from the broker's store (the Composio failure) | OpenBao secrets are never kept (revocation goes by accessor); GitHub tokens are sealed, bound to their grant, and erased once a probe sees them dead, or 24 hours after they expire (later if a probe saw one working after its expiry, or if the broker does not run); files are private to the user. Reading the key seed unseals them, so the sandbox must keep agents out of the state directory |
| (g) Supply or override the upstream credential (the ContextForge failure) | A holder never supplies or names a credential, and the configuration lives in the state directory |
| (h) Get a broader credential than configured | The configuration refuses broad scopes (repositories and permissions required, never `root`); a backend that grants more is undone; a token role bounds what a leaked OpenBao broker token can mint; a derived credential cannot exceed its parent in scope or lifetime (a GitHub token, whose hour cannot be shortened, is refused once it would outlive its parent) |
| (i) Burn the kernel's time with what a holder appends to a token: Datalog, including a rule named so that it prints as a fact, or many blocks | Blocks are decoded from the token's protobuf, never from printed Datalog; anything but facts, any key but an Ed25519 key, and a token over a fixed limit on its length, blocks, facts, strings or text, is refused before a signature is verified; a delegation is refused at the first block without a trusted co-signer, and at a hop that leaves too many grants; the kernel runs no Datalog on tokens (ADR-0027) |
| (j) Read the secrets in the environment Claude Code hands an MCP server | The launcher starts servers with an allowlisted environment and logs the names of what it withheld |
| (k) Have a server's credentials issued to a session other than the one running (a configuration that sets `CLAUDE_CODE_SESSION_ID`, or a forged record) | Credentials are issued only when that variable agrees with the guard's record of the session the parent Claude process is running. `SessionStart` writes that record; agents are denied `sanitaire guard hook`, the only command that writes it. Residual: `exec` of a renamed copy |
| (n) Use a server's credential through a method other than `tools/call`, or a message the launcher cannot parse | Every client message except the session's plumbing goes through the gate; batches and unparseable lines are refused |
| (l) Keep using a server's credential after an untrusted read, through a subagent or across `/clear` | Every call is gated on every agent in the session; an exposed session's calls are refused and the server's credentials revoked; a new session gets new credentials and the old ones are revoked. A renewal asks the gate again, so an exposed session gets none, and the credential it replaces is revoked. When the launcher is stopped, by a closed input or a signal, it puts the revocations on record first. Residual: killed before that, or by `SIGKILL` alone, it leaves credentials that work until they expire |
| (o) Widen a delegation: append a block granting more, or have a hop name broader grants | A holder's block makes a delegation token invalid; grants intersect across every block, so even a kernel's hop only narrows; nothing outside the vocabulary is accepted (§5.5) |
| (p) Strip the exposure from a delegation, or forge a hop | The kernel that saw the hop writes the delegator's compartment and signs it; removing a block breaks Biscuit's signature chain; a hop counts only when a kernel trusted for the delegator's SPIFFE trust domain signed it |
| (q) Keep using authority a quarantined agent handed on | Quarantine revokes the block that delegated to it, so every token through it is refused and the gate denies its delegates (`outside-delegation`). Across kernels the token's expiry, at most seven days, bounds it until revocations are shared |
| (r) Trade a delegation token for a credential its actor should not hold | The token's grants and the holder's gate must both allow it; actor tokens and scopes are refused; agents may not run `sanitaire broker exchange`, which also refuses outside a terminal a person opened |
| (m) Run the launcher as the agent, so its child prints the credential | The guard denies agent commands that run `sanitaire mcp run` through the guard's name or any path (a renamed copy), sparing only the Python SDK's own `mcp run`. Run from the agent's shell, the launcher's parent is that shell, not Claude, so it gets no credentials. Residual: `exec` of a renamed copy found on the search path. It still needs the state directory, which the sandbox must keep from agents, and the fence revokes the credential once the session reads untrusted content |

**AT8: Get past `sanitaire gateway` (A1).**

| Path | Mitigation |
|---|---|
| (a) Leave exposure behind by calling under a new identity | Exposure is keyed to an attested SPIFFE ID, never to `_meta`, `clientInfo` or a connection. Identities come from SPIRE or another SPIFFE implementation; the development trust domain's `sanitaire gateway token` refuses outside a terminal a person opened, and the guard denies it to agents |
| (b) Claim an identity in another trust domain, with a certificate or key of one's own | An X.509-SVID must chain to an authority of the trust domain its URI names, and a JWT-SVID must be signed by a key of its subject's trust domain; authorities are never pooled across trust domains |
| (c) Replay a JWT-SVID minted for another service | The audience must be the gateway; expiry is enforced; `none` and HMAC algorithms are refused |
| (d) Resume another caller's work through a server handle: a legacy session id, a task id or a `requestState` | Sessions and tasks are bound to the caller that opened or created them; a `requestState` is wrapped in an HMAC-signed envelope bound to the caller, the server, the method, a digest of the request and an expiry |
| (e) Have something between the gateway and the server act on a different tool than the gate decided: headers that disagree with the body, or a header sent twice | In either era, every routing header present must match the body and appear once (400, -32020); an `Mcp-Param-*` header must be declared by the tool's `x-mcp-header` and carry the argument's value; the gateway relays exactly the values it checked |
| (f) Pass a token to the server, or override the gateway's credential (token passthrough, the ContextForge failure) | Only the protocol's own headers are relayed; the gateway sets its credential itself |
| (g) Have a server claim its results are trusted | `sanitaire/` keys a server sets on a result are stripped; the label comes from the gateway's profile of the server |
| (h) Inject through what a server asks the client: sampling, elicitation, roots, in `input_required` or on a legacy stream | Only the kinds of input the server's profile allows are relayed; others are refused on the client's behalf. A relayed sampling request is recorded as a flow from the server, so an untrusted server's sampling exposes the caller. An elicitation is addressed to the person and is not; a client whose model answers elicitations should not be allowed them from untrusted servers |
| (i) Launder exposure through a shared server: write what an untrusted page said, for another agent to read | A stateful server's data is a `memory` node: writes from an exposed caller expose it, and readers after the write are exposed (time-respecting paths). A server profiled stateless, or a tool whose effect is understated, under-taints: read-write is the default effect |
| (j) Use a server's authority through a method other than `tools/call` | `resources/read`, `prompts/get`, `completion/complete` and unknown methods are decisions on the server; only the protocol's plumbing is relayed ungated |
| (k) Have the gateway deliver a result it did not record | The flow is recorded before the result is relayed; if it cannot be, the result is withheld, and once the log cannot be written the gateway refuses everything |
| (l) Escape a delegation's bound by leaving the token off, or presenting another agent's | The bound stays once accepted; a token is accepted only if its current actor is the authenticated caller |
| (m) Infect an agent, or record decisions, through questions an enforcement point asks | Only `sanitaire.enforce` evaluations record anything; only configured enforcement points may ask or report flows, and one with an entry under `[authzen.subjects]` only for the agents it fronts |
| (n) Reach the gateway from a web page (DNS rebinding) | A request whose `Origin` is not allowed is refused |
| (o) Inject through a tool's description or the server's instructions, or change them after review (a rug pull) | Definitions and instructions are pinned as first seen; a changed definition is withheld and its tool refused, and changed instructions are not relayed, until an operator resets the pins. A server not vouched for is configured `definitions = "untrusted"`, and its listings expose whoever reads them. Residual: a malicious first listing of a pinned server |
| (p) Smuggle data to a server outside a call's arguments: in input responses, `_meta`, or a field of one's own | Everything a call or read sends is labelled, so the confidentiality rule and the credential scan see it; refined mode refuses an exposed caller's call that carries anything besides its arguments |
| (q) Send a server data in a notification | Clients may send only the protocol's own notifications, rebuilt from their protocol fields (no free-text reason or message, no fields of their own) |
| (s) Signal to a server through headers or ids a notification or answer carries | Notifications, answers and streams carry no routing headers; free-form trace state is dropped; ids in notifications are short tokens one way and the client's own the other. Residual: a compromised client process controls request ids and its own network access, so the gateway is not its sandbox |
| (t) Use another caller's credential, or have a server act for one caller with another's authority | Each caller's credential from the broker is presented only on that caller's requests to that server, and never shown to it; a caller holds it in the contact graph under its own grant |
| (u) Keep using a credential after exposure | A credential whose revocation is requested is never presented again; the fence's request is queued in the same step as the log entry, and the broker revokes it, probes it and records what each probe saw in the gateway's log, and writes a receipt that says which were proven dead; an exposed caller gets no new one. Residual: a request already relayed when the caller became exposed completes |
| (v) Obtain a credential during the mint, while the caller becomes exposed | The gate is asked again when the grant is recorded, without recording a decision; if it now refuses, the broker revokes what it minted, and tries again until a probe shows it dead |
| (w) Trade someone else's delegation token at `/oauth2/token`, or one that does not cover the credential, or while exposed | The token's current actor must be the authenticated caller, its signers trusted for their trust domains, and it must cover `request_credential` on the credential; the gate must allow it; only credentials under `[broker] exchange`; actor tokens refused |
| (x) Lose a revocation by stopping the gateway between writing the log and the queue | On start, and until it has read the log once, the gateway has the broker carry out every revocation the log requests and does not show settled, whether or not it was queued; a queue that cannot be written stops the gateway |
| (r) Reach the model through a server's notification | Notifications that carry words (log and progress messages, task notifications) are recorded as flows from the server before they are relayed; those that carry none are rebuilt from their protocol fields, so text added to them is dropped |

**AT9: Get past an enforcement point another gateway runs: agentgateway's ExtMcp processor, or the ContextForge plugin (A1).**

| Path | Mitigation |
|---|---|
| (a) Call without being identified, so no exposure attaches | The adapter refuses a call whose `caller` metadata is missing; the plugin refuses a call whose user ContextForge did not authenticate. Callers are named by the gateway's own authentication, never by the request |
| (b) Speak for another agent through an enforcement point, or from a compromised one | Enforcement points authenticate with SPIFFE identities, and `[authzen.subjects]` bounds the agents each may ask about or report flows for; a batch that strays is refused whole |
| (c) Have the answer reach the model unrecorded: a JSON-RPC error (which skips agentgateway's response check), a notification, an error ContextForge's post hook never sees | Every allowed call records its answer with the decision (`record_result`), before the call is forwarded; the report after the call is a second record, and a result that cannot be reported is withheld |
| (d) Get through while Sanitaire is unreachable or the plugin fails | Every failure refuses: the adapter answers a failed check with a refusal and agentgateway's processors fail closed by default; the plugin turns every exception into a violation, whatever `fail_on_plugin_error` says. Residual: an operator who sets `failOpen` or disables the plugin |
| (e) Reach the adapter directly and assert any caller | It listens on loopback only, beside agentgateway, and its assertions are bounded by its subject scope. Residual: a process on that host that can reach the port |
| (f) Take a trusted server's label: register a ContextForge gateway named like it, give tools names that start with its slug, serve a resource under its URI scheme | The plugin attributes an answer only by what no server or client chooses: a tool's gateway id and upstream name from ContextForge's records, looked up exactly; slugs, display names and resource URIs are never used, so resources and prompts through ContextForge are from an unknown server. agentgateway's targets are named in its own configuration. A server the Sanitaire gateway does not know is untrusted and its tools are high sensitivity |
| (g) Launder through a stateful server between the decision and the read | The report after the call records the read after the writes before it. Residual: a write between the decision and a read that ends in a JSON-RPC error, recorded only at the decision |
| (h) Change the call after Sanitaire allowed it: a processor or plugin that rewrites the arguments later | Sanitaire's processor or plugin must be the last that rewrites a call (agentgateway runs processors in order; ContextForge by priority). Residual: a misordered configuration |
| (i) Use a tool whose definition changed (a rug pull) through the other gateway | A tool whose pinned definition changed is refused whichever gateway asks. Residual: definitions are pinned only from listings Sanitaire's relay sees |

**AT10: Get an untrusted value past a sink by declassification: a type, or a binding (A1).**

| Path | Mitigation |
|---|---|
| (a) Have the agent claim a value is safe, or an adapter claim a validator passed | Typed acceptance is the kernel's own check of the value against the type the sink's profile declares; types come from the operator's configuration, never from the model, the request or a server's description |
| (b) Pick the most harmful value the type allows | Types are low-capacity, and the operator chooses each so that every value is acceptable at the sink (an email recipient is never typed). Residual: steering among accepted values |
| (c) Pass a value whose checked form differs from what the sink receives: a hash of another value, two integers beyond ±2^53 that share a canonical form, a decimal like `1.00000000000000000001` that reads as `1`, a duplicate key | The kernel derives the reference itself and refuses one that disagrees; a value holding any number but an integer within ±2^53 written as one has no reference, so it is neither typed nor bound; the gateway forwards the request it parsed, so the server receives the value checked. Residual: a third-party enforcement point that forwards bytes it parsed differently |
| (d) Look like an allowed value: case, Unicode confusables, a near-miss version | `one_of` compares canonical JSON exactly; dates and versions follow strict grammars; a pattern must match the whole string within a byte limit |
| (e) Reuse an acceptance: replay a typed endorsement's reference later, or carry it to another sink or argument | Each acceptance names its decision, expired before it was made (at causal time zero), and is never kept; it names one sink and one argument |
| (f) Add a binding: append it at a hop, or have an exposed delegator hand one on | Only the authority block may bind; a hop carrying a binding is refused; a binding must lie within a grant, narrowed grants narrow it, and revocation ends it |
| (g) Use a value the principal bound for another purpose | A binding names its action, sink pattern and argument; the same value elsewhere is not bound |
| (h) Leak confidential data through typed values, a bit per call | A type never lowers confidentiality: the value keeps its sources' confidentiality, and the sink's `accepts` still applies |
| (i) Repeat accepted calls to chain small effects | Residual: there is no budget on repeated acceptances yet |
| (j) Steer the agent to a bound value: send the attacker's message, or the user's secrets, to a recipient the principal named | A binding authorizes a value for one argument, never the content beside it. Residual: in the AgentDojo worst case, bindings admit 3 of 609 attacks, each a send to someone the user named ([evaluation](/docs/eval#what-it-costs)) |
| (k) Slip an unbound value into a list of bound ones | A list is bound only when every element is a bound value; one stranger leaves the argument untrusted |

## 8. Residual risks

| Risk | Status |
|---|---|
| Injected agents steering *within* allowed, low-sensitivity actions (COBRA-style branch steering) | Bounded by sink sensitivity, not prevented |
| Side channels through timing or error messages | Not addressed in v0.1 |
| Over-tainting reduces utility | Measured against topology and mitigated by refined mode, endorsement and epidemiological targeting (Phase 9) |
| Hooks that silently fail open in some frameworks | Each adapter documents whether it can enforce; observe-only seams are flagged |
| Approval fatigue | Approvals are rare and hash-bound, but humans still approve the wrong thing |
| A trusted agent copying a secret without a recognisable format into a sink that does not accept secrets | Measured on MCPHunt's traces: the gateway's credential scanner stops a fifth of policy-violating leaks; declaring servers secret stops all of them and nearly every task ([evaluation](/docs/eval#mcphunt-replay)). Value-level confidentiality is not built |

## 9. Change log

- v0.1 (2026-11-14): initial model.
- v0.1.1 (2026-11-15): AT6, attacks on `sanitaire guard` (ADR-0013).
- v0.1.2 (2026-11-15): AT6 (i), shell expansions and case-insensitive file systems.
- v0.1.3 (2026-11-19): AT6 (f), snapshots of the session's kernel (ADR-0014).
- v0.1.4 (2026-11-19): AT6 (b), approving in `sanitaire tui`.
- v0.1.5 (2026-11-19): AT6 (b), commands MCP tools run, and terminals Claude started.
- v0.1.6 (2026-11-19): AT7, the broker (ADR-0015).
- v0.1.7 (2026-11-19): AT7 (e), (h) and (i), from automated review: receipts require the whole pinned key, derived credentials cannot outlive their parents, and provenance tokens carrying Datalog are refused before evaluation.
- v0.1.8 (2026-11-19): AT7 (j)–(m), the MCP launcher (ADR-0016).
- v0.1.9 (2026-11-19): from automated review: AT6 (f), agents may not run `sanitaire guard hook` (a forged event could reset an exposed session; this predates the launcher); AT7 (k) and (n), the launcher gates every message, checks the current session every two seconds by the clock, and its session record is protected the same way.
- v0.1.10 (2026-11-20): AT7 (i), token blocks are read from their encoding: a rule named `ok(1); //` printed as a fact and got past the check of v0.1.7. AT7 (o)–(r), delegation tokens and token exchange (ADR-0017).
- v0.1.11 (2026-11-20): AT8, the gateway (ADR-0018).
- v0.1.12 (2026-11-20): from automated review: AT8 (e), routing headers are checked in either era and `Mcp-Param-*` against the tool's declarations; (o), definitions and instructions are pinned; (p)–(r), data outside a call's arguments is labelled, clients send only protocol notifications, and servers' notifications are flows.
- v0.1.13 (2026-11-20): from automated review: AT8 (q) and (r), notifications are rebuilt from their protocol fields in both directions; (e), `Mcp-Param-*` numbers are compared exactly.
- v0.1.14 (2026-11-20): from automated review: AT8 (s), outgoing headers follow an explicit policy (routing headers only once checked, no free-form trace state); ids kept in notifications must be ones the client issued; `Mcp-Param-*` numbers are compared as exact decimals.
- v0.1.15 (2026-11-25): AT8 (t)–(x), credentials per caller and token exchange in the gateway (ADR-0019).
- v0.1.16 (2026-11-25): AT9, enforcement points in agentgateway and ContextForge; AT8 (m), subject scopes for enforcement points (ADR-0020).
- v0.1.17 (2026-11-25): from automated review: AT9 (f), the ContextForge plugin attributes answers only by gateway id: a gateway named like a trusted server, a slug prefix and a resource URI could each have passed for one.
- v0.1.18 (2026-11-25): AT10, typed declassification and value-level authority binding (ADR-0021).
- v0.1.19 (2026-11-25): from automated review: AT10 (c), only integers within ±2^53 written as integers count as exact; a fraction or exponent could stand for a decimal its double does not equal.
- v0.1.20 (2026-11-25): AT10 (j), steering to bound values, measured on AgentDojo; (k), a list is bound only when every element is.
- v0.1.21 (2026-11-29): residual risk of secrets the scanner cannot recognise, measured on MCPHunt.
- v0.1.22 (2026-12-22): AT7 (d)–(f) and AT8 (u): an expiry is not proof, a receipt covers one incident and names its cause, and a GitHub token's secret is kept for a day after its expiry so a probe can still run (ADR-0024).
- v0.1.23 (2026-12-22): AT7 (b) and (l), and AT8 (x): the log decides what is owed, any later session finishes it, and the launcher renews credentials, revokes the ones it replaces and handles signals (ADR-0024).
- v0.1.25 (2026-12-23): AT7 (i), what a token may hold is limited before its signatures are verified, and the kernel runs no Datalog on tokens (ADR-0027).
