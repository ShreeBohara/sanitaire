---
title: Semantics v0.1
description: The precise model behind Sanitaire — contact graph, SEIQR compartments, labels, the gate, containment, revocation, recovery and evidence.
---

**Status:** draft for review (2026-11-14). The key words MUST, MUST NOT, SHOULD and MAY are used as
in RFC 2119. Section numbers (§) are cited by the wire types in `crates/schema` and by the TLA+ model
in `specs/tla`.

## 1. Scope and versioning

This document specifies the observable behavior of a conforming Sanitaire **kernel**:
- what it records;
- when a node changes compartment;
- when the gate allows or denies an action;
- what containment does;
- when a revocation counts as verified;
- what evidence it produces.

It does not specify how adapters intercept calls in a given framework, how events are stored, or
the user interface.

Documents carry `spec: "0.1"`. Until 1.0, breaking changes bump the minor version.

### 1.1 Design goals

| # | Goal |
|---|---|
| G1 | **Model independence.** No guarantee depends on a language model following instructions. |
| G2 | **Deterministic gate.** Decisions on high-sensitivity sinks are a pure function of recorded facts and policy. |
| G3 | **Fail closed.** If provenance is missing or unverifiable, high-sensitivity sinks are denied. |
| G4 | **Bounded collateral.** Containment acts only on nodes that are causally reachable from the outbreak. |
| G5 | **Verifiable.** Every state change and containment action leaves signed, hash-chained evidence. |

### 1.2 Threat model in one paragraph

The adversary controls the content of untrusted feeds, and possibly some tools or MCP servers. Once
untrusted content reaches an agent, assume the adversary fully controls that agent's reasoning: it
may call any tool the agent can see, with any arguments.

The adversary cannot:
- forge kernel signatures or break the cryptography;
- escape operating-system isolation (an explicit assumption);
- tamper with the kernel process itself.

The full model is in [`docs/threat-model.md`](../../docs/threat-model.md).

## 2. The contact graph

### 2.1 Nodes

A node has an identifier (`NodeId`, a SPIFFE ID is recommended), a kind (`NodeKind`), and optionally a
`sensitivity` (for credentials and sinks) and a `criticality` (the cost of quarantining it, used in
§7.1).

| Kind | Meaning |
|---|---|
| `principal` | A human or accountable owner. **The root of trust.** |
| `agent` | Anything that decides what to do next, usually LLM-driven. |
| `tool`, `mcp_server` | Callable capabilities. |
| `memory` | Vector stores, notes, persistence files such as `SOUL.md`. |
| `repo`, `file` | Source and documents. |
| `ci_cache`, `artifact`, `package` | Build state and published outputs. |
| `credential`, `grant` | Secrets, tokens, OAuth grants and other delegated authority. |
| `feed` | Web pages, email, issues, pull requests and other external content. |

Trust anchors:
- Data authored by a `principal` over an authenticated channel is `trusted`.
- Data from a `feed` is `untrusted`.
- A `tool` or `mcp_server` declares the integrity of each output in its manifest. Anything undeclared is `untrusted` (**default-untrusted**).

### 2.2 Edges

An edge `(u, v, kind, L, t)` records that data with label `L` flowed from `u` to `v` at causal time
`t`. Edges are append-only, so the graph is a temporal multigraph.

| Kind | Direction and meaning |
|---|---|
| `delegates` | `u` handed a task (and its context) to `v`. |
| `reads` | `v` read data from `u`. Tool results are recorded as `reads` from the tool to the caller. |
| `writes` | `u` wrote data into `v` (memory, file, repo, cache). |
| `invokes` | `u` called tool `v`; the edge carries the arguments. |
| `derives` | Credential `v` was minted from the authority of credential or grant `u`. |
| `publishes` | `u` published artifact or package `v`. |

### 2.3 Causal time

Every event carries a hybrid logical clock (HLC) timestamp `(wall_ms, logical, node)`, ordered
lexicographically and maintained as in Kulkarni et al. (2014):
- A local event or send advances the clock past both the local clock and physical time.
- A receive advances it past the sender's timestamp.

Provenance tokens carry the sender's timestamp (§5.4), so causal order survives process boundaries
without synchronized wall clocks.

A **time-respecting path** is a sequence of edges `e₁ … eₖ` with `eᵢ.to = eᵢ₊₁.from` and
`t(eᵢ) < t(eᵢ₊₁)`. Exposure only travels along time-respecting paths.

## 3. Events and episodes

The kernel records `Event`s: an envelope (`spec`, `id`, `episode`, `hlc`, `actor`) plus a typed `body`
(`node_registered`, `edge_recorded`, `state_changed`, `decision`, `endorsement_granted`,
`containment_action`, `revocation_requested`, `revocation_probed`, `revocation_closed`, `released`).
Events are immutable; a correction is a new event. A reader that meets a kind it does not know MUST
refuse the log rather than skip the entry.

An **episode** is the unit within which exposure is monotone, typically one task or session for a
set of nodes. A node that is released (§9) starts a new episode for itself.

## 4. Compartments (SEIQR)

### 4.1 States

| State | Meaning |
|---|---|
| **S**usceptible | No untrusted data has reached the node in this episode. |
| **E**xposed | The node read or received untrusted data. v0's "tainted". Exposed is *not* infected: an exposed agent keeps doing safe work. |
| **I**nfected | Misuse has been confirmed (§4.2, T2). |
| **Q**uarantined | A containment rung of `credential_revoke` or higher has been applied (§7.2). |
| **R**ecovered | The node was released after the release criteria were met (§9). |

### 4.2 Transitions (normative)

| # | From → To | Trigger |
|---|---|---|
| T1 | S → E, R → E | The node receives data whose label has `integrity = untrusted` (P1–P3). |
| T2 | E → I | The node attempts an action on a high-sensitivity sink and the gate denies it because an authority-bearing argument is untrusted and not endorsed. This is the lethal trifecta: exposed, reaching for authority, acting outward. External detectors MAY propose T2 with evidence, but the kernel MUST NOT require them. |
| T3 | S, E, I → Q | The controller applies `credential_revoke` or a higher rung (§7). |
| T4 | Q → R | Release (§9). |

No other transitions exist. In particular, **E → S never happens within an episode**: exposure is
monotone. Only release resets a node, and only from Q. Integrity for a specific sink is raised only
by endorsement (§5.3), which never changes a compartment.

This monotone rule is the safe default. PlanTERS (arXiv:2611.11506) proves in Isabelle/HOL that
revoking injectable capabilities at the first untrusted read, and never re-granting them, makes
every plan relatively secure under stated assumptions.

### 4.3 The fence rule (normative)

When a node enters E, the kernel MUST do all of the following before it processes any further
action from that node:
- stop presenting high-sensitivity tools to it (§6.3);
- treat every high-sensitivity credential the node holds as unusable, and request revocation of any
  that exist outside the kernel, together with their derivation closure (§8.1);
- record the transition with its evidence.

## 5. Labels

### 5.1 The lattice

A label is `(integrity, confidentiality, origins, endorsements)`. The join `⊔` combines labels
component by component:

| Component | Order | Join |
|---|---|---|
| Integrity | `trusted` < `untrusted` | max |
| Confidentiality | `public` < `internal` < `secret` | max |
| Origins | set of `NodeId` | union |
| Endorsements | see §5.3 | Keep an endorsement only if every `untrusted` operand carries that same endorsement. A `trusted` operand needs none, so it does not remove the other operand's |

### 5.2 Propagation (normative)

| Rule | Statement |
|---|---|
| P1 (feeds) | Data read from a `feed` has `integrity = untrusted` and `origins ∋ feed`. |
| P2 (tool results) | Tool and MCP results take the integrity declared in the server's manifest for that output, defaulting to `untrusted`; the tool joins `origins`. |
| P3 (context) | Anything an agent produces is labeled with the join of every label in its context at the time. Once an LLM agent is exposed, all its outputs are `untrusted`. This is the coarse, node-level fallback. |
| P4 (value-level refinement) | When an adapter can attribute a value to specific inputs through deterministic data flow, the kernel MAY label the value with the join of only those inputs. Examples: an argument copied from a value the principal typed, or a recipient resolved from the principal's address book by code. A model's *claim* about where a value came from MUST NOT be used. |
| P5 (write-time labels) | Writes to memory, files, repos, caches and artifacts store the label with the data, and later reads reapply it. Data cannot be laundered through storage. |

**Which flows expose which nodes (node level).** Only flows of data carry exposure: `delegates`,
`reads`, `writes` and `publishes`. An `invokes` edge carries arguments into a stateless tool,
whose results return as separate `reads` edges labeled by P2, and a `derives` edge records lineage
of authority, not data. Only nodes that hold data can become exposed: agents, memory, repos,
files, caches, artifacts and packages. Principals are the root of trust, feeds are untrusted by
definition, tools and MCP servers are modeled as stateless (a stateful store is a `memory` node),
and credentials and grants carry authority. Within these rules, a node is exposed from the
earliest time untrusted data reaches it along a time-respecting path (§2.3).

### 5.3 Endorsement (scoped declassification)

An endorsement `(id, sink, validator, fields, expires)` lets named fields of an untrusted value satisfy
one sink's integrity requirement until `expires`.

- Endorsements are produced only by **deterministic validators**: schema, enum, range, regex,
  allowlist or address-book lookup. The validator runs on the value directly, or on the output of a
  *quarantined extractor*, a model with no tools and no authority.
- A human approval MAY serve as a validator. It MUST be bound to the canonical hash
  (JCS-SHA-256, RFC 8785) of the fully resolved action. An approval that is not bound this way can be
  replayed for a different operation, as Loopjacking showed.
- Endorsements are events. They never change a node's compartment and never raise integrity for any
  other sink.

**Typed endorsement.** A sink's profile MAY declare, per authority-bearing argument, a
**low-capacity type**: `boolean`, `one_of` (at most 256 listed scalars), `integer` (between bounds
within ±2^53), `date` (`YYYY-MM-DD`), `semver` (at most 64 bytes), or `pattern` (a regular
expression the whole string must match, at most 128 bytes). The operator declares it, and chooses
it so that every value of the type is harmless at the sink: an attacker who controls the argument
chooses among the type's values and nothing else.
- When an authority-bearing argument is untrusted and no recorded endorsement covers it, and the
  adapter supplied the argument's value, the kernel MUST check the value against the declared type
  itself. If the value conforms, the argument stands as endorsed for this decision.
- An adapter's claim that a value passed a validator is not a typed endorsement; the kernel checks.
- An enforced decision that is not a denial records one `endorsement_granted` event per argument
  accepted this way. It names the value's reference, the type as its validator (`type:` and the
  type's canonical JSON), the sink and the argument. Its identifier names the decision, and it
  expired before it was made (at causal time zero), so it covers that decision alone and does not
  depend on the clock. An evaluation records nothing.
- A type never lowers confidentiality: a low-capacity value still carries its sources'
  confidentiality, because what leaks through a few bits per call accumulates over calls.

**Value references.** A value's reference is `sha256:` followed by the lowercase hex SHA-256 of its
RFC 8785 canonical JSON. RFC 8785 writes numbers as IEEE 754 doubles, so distinct literals can share
a canonical form while a sink that reads the literal precisely receives something else: two
integers beyond ±2^53, or `1.00000000000000000001` and `1`. A referenced value MUST therefore hold
no number but integers within ±2^53 written without a fraction or exponent; any other value has no
reference, and MUST be neither endorsed by type nor bound (§5.5).
When an argument carries both a value and a reference, the reference MUST be the value's.

### 5.4 Provenance across process boundaries

When data crosses a process or protocol boundary (MCP, A2A, HTTP), the sending kernel attaches a
provenance token: an append-only Biscuit carrying the label facts and the sender's HLC, co-signed by
the kernel as a third-party block.

The receiving kernel MUST verify the token. On a channel declared to carry provenance, a missing or
invalid token makes the data `untrusted` (G3). Verification reads label facts only from the
authority block and from third-party blocks signed by trusted kernels; facts in blocks appended by
anyone else are ignored, since they could otherwise forge endorsements. Kernels write only facts, so
a token with a block that carries rules, checks, scopes or public keys is invalid, whoever signed the
block. A verifier reads the facts themselves and evaluates no Datalog.

Within one block an identifier names one endorsement, and the endorsement covers the fields that this
block lists under it. So a forwarding kernel can repeat another's endorsement but not extend it. A
kernel MUST NOT write a block that gives two different endorsements one identifier, and a verifier MUST
refuse a token if a block it reads label facts from does. The label carries the endorsements of every
block it is read from, also one that a later block leaves out (§13).

Labels can only accumulate, because removing a block invalidates the token. The carrier formats for
MCP `_meta`, A2A extensions and OTel attributes are specified separately in Phase 6.

A verifier MUST read a token's blocks from their encoding, never from printed Datalog: a Biscuit
printer that does not escape names and strings can make a rule print as a fact.

**Limits.** Whoever holds a token can append blocks to it. So a verifier MUST refuse a token over any
of these limits, and MUST do so before it verifies a signature:

| Limit | Value |
|---|---|
| Length of the token as text | 524,288 characters |
| Blocks | 64, and 17 in a delegation (§5.5): the authority block and 16 hops |
| Keys: the one each block names for the next, and a third-party block's signer | Ed25519 only |
| Facts in one block | 900 |
| Strings in one symbol table; a third-party block has its own, and all others share one | 4,096 |
| Text the facts name: their own names and every string in their terms, each time it occurs | 4 MiB |

A kernel MUST NOT issue a token that it would refuse to read.

### 5.5 Delegation

Authority travels with a **delegation token**: a Biscuit carried along `delegates` edges.
- **Authority block,** signed with the minting kernel's token key. It names the principal, the first
  actor, the actor's **grants**, the issuing HLC, an expiry and a depth limit.
- **Hop blocks.** Each later block is a third-party block signed by the kernel that saw the current
  actor hand its authority on. It names the delegator and the new actor, the **delegator's
  compartment** as that kernel knew it, and optionally narrower grants, an earlier expiry or a lower
  depth limit.

A grant is an action (`call_tool`, `request_credential`, `mint_credential`, or `*` for all three)
and a resource pattern: a node identifier, or a prefix followed by `*`.

**Value-level authority binding.** The authority block MAY also carry **bindings**: within one of
its grants, an action, a resource pattern, an authority-bearing argument, and the references of the
values the principal binds that argument to. A binding is the principal's own authority for a value
(P4): an argument whose value is bound for the action and sink stands as trusted for that argument,
whatever its label says, for as long as the delegation is in force (unexpired, unrevoked).
- Only the authority block binds. A hop that carries a binding is outside the vocabulary, so the
  token is refused: no actor can add a binding, exposed or not.
- A binding lasts only where the remaining grants reach. Narrowed grants narrow it to them; grants
  that no longer reach its sinks end it.
- A binding is per argument: the same value under another argument, or for a sink outside the
  binding, is not bound. An argument whose value is a non-empty array is bound when every element
  is a bound value, as a list of recipients each the principal named.
- An enforced decision that is not a denial records an `endorsement_granted` event for each bound
  argument, naming the principal as its approver, recorded the same way as a typed one.

Blocks carry facts only, and the verifier combines them:

| Fact | Combination |
|---|---|
| Grants | Intersected: an action is allowed only if every block that carries grants allows it |
| Bindings | From the authority block only, narrowed to the intersected grants |
| Expiry | The earliest |
| Depth limit | Every limit applies: a block allowing `n` further hops allows at most `n` after it |
| Exposure | The chain is exposed if any delegator was exposed, infected or quarantined at its hop |

A verifier MUST refuse a token if any of these hold:
- it is over a limit, below or in §5.4;
- a block is not in the vocabulary, or carries a rule, check, scope or public key;
- a hop is not a third-party block signed by a kernel it trusts for the delegator; a hop that names
  no trusted kernel as its signer MUST be refused before any signature is verified;
- a hop's delegator is not the previous actor;
- a hop does not follow the previous block in causal time;
- a depth limit is exceeded;
- the token has expired, or contains a revoked block (§8.4).

So no block can widen what the token allows, and exposure a kernel recorded cannot be removed.

**Limits.** A delegation has limits besides those of §5.4:

| Limit | Value |
|---|---|
| Depth limit that a block may set | 16 |
| Grants in one block | 64 |
| Grants left after a hop | 512 |
| Bound values | 256 |
| Name of the argument in a binding | 128 bytes |
| Text of the bindings, narrowed to the grants that are left | 4 MiB |

- To count the grants that are left, intersect them pair by pair: where a grant left so far and one of
  the hop's overlap, the narrower action and the narrower pattern remain. Then leave out every grant
  that another single grant covers.
- Bindings that share an action, a pattern and an argument are one binding with all their values. It
  counts once for every grant it meets, with its action, pattern, argument and values as narrowed to
  that grant.

**Trust domains.** A node identifier with the `spiffe` scheme MUST be a valid SPIFFE ID. A kernel
may bind a SPIFFE trust domain to the keys allowed to mint, or co-sign hops, for it. A hop whose
delegator belongs to a bound domain counts only if one of those keys signed it.

**Recording.** A kernel that mints a delegation, hands one on, or accepts one from another kernel
records the `delegates` edge into the new actor and a `delegated` event. It accepts one by verifying
it. The edge carries an untrusted label when the chain is exposed, so the actor is exposed here too
(T1). The `delegated` event bounds the actor's authority by the token's grants, expiry and blocks.
A later delegation to the same actor replaces it.

**Reading the chain.** The chain reads as an RFC 8693 `act` claim, the current actor outermost. As
RFC 8693 requires, only the current actor's grants decide what it may do; the earlier actors
matter for exposure.

## 6. The gate

### 6.1 Inputs

A request is `(subject, action, resource, arguments, context)`, the shape of an AuthZEN
evaluation. Each argument carries a label, and MAY carry its value (as JSON) or its reference
(§5.3). The kernel uses a value only to derive its reference and check its type, and never
records it. Facts are:
- the subject's compartment;
- the argument labels;
- the resource's sensitivity;
- the sink's declared **authority-bearing arguments**, from the tool schema. These say who, where and
  how much: `recipient`, `amount`, `repo`, `target`, `registry`.

### 6.2 The sink rule (normative)

| Subject | Sink | Authority-bearing arguments | Verdict |
|---|---|---|---|
| Q | any | any | **deny** |
| I | high | any | **deny** |
| any (not Q) | low | any | allow, subject to the confidentiality rule |
| S or R | high | all trusted or endorsed | allow |
| S or R | high | some untrusted, not endorsed | deny, or escalate if policy says so |
| E | high | *coarse mode (default):* any | **deny** (fence) |
| E | high | *refined mode:* all trusted or endorsed | allow |
| E | high | *refined mode:* some untrusted, not endorsed | **deny**, and T2 (E → I) |
| any | any action outside the subject's delegated authority (§5.5) | any | **deny**, never escalated |

Refined mode is opt-in per sink. It holds even if the injection induced the call, because the
call's effect is bounded by what the principal authorized: the attacker cannot redirect who, where
or how much.

**Confidentiality rule.** Data labeled `c` may flow to a sink only if the sink accepts confidentiality
`c`. For example, `secret` data must not reach a public egress sink.

**Escalation.** Policy MAY turn a deny into an escalation (human approval). The baseline escalates only
when a clean (S or R) subject offers an untrusted authority-bearing argument to a sink configured
to escalate. Denials of quarantined, infected and fenced subjects, and confidentiality violations,
are never escalated. A granted approval is an endorsement (§5.3).

### 6.3 Tool visibility

High-sensitivity tools are removed from the tool lists presented to fenced subjects. MCP 2026-07-28
permits `tools/list` to depend on the caller's authorization, so this is spec-compliant. Blocked calls
return as tool errors (`isError`), so the agent can continue safe work.

### 6.4 Credentials and delegated authority

A credential request is a sink action on the credential node.

- Issuance MUST happen below the model. The credential is injected into the tool runtime (environment,
  header or file descriptor) and is never returned into model context.
- Each issued credential is recorded as a `credential` node, with a `derives` edge from its parent.
- **Delegating authority is itself a sensitive sink for the delegator.** Minting a high-sensitivity
  derived credential requires that neither the minter nor the recipient is fenced.
- Refined mode never applies to credential requests or minting. An exposed node must not hold
  high-sensitivity authority at all (§4.3, INV-1), however its arguments are labeled.
- A credential issued to an agent that holds a delegation records the agent's chain (§5.5). A
  delegation token MAY be exchanged for a credential (RFC 8693 token exchange); the token's grants
  and the holder's gate MUST both allow it.

### 6.5 Determinism and failure

A decision is a pure function of the facts and the policy (G2).
- If the control plane is unreachable, the kernel decides from local facts.
- For high-sensitivity sinks, missing or unverifiable provenance means deny (G3).
- A sink with no registered profile is treated as high sensitivity, with every argument
  authority-bearing and only public data accepted.

### 6.6 Policy

Sink rules are Cedar policies, evaluated with labels and graph facts passed as context (ADR-0008).
A policy update MUST be checked to *narrow* what is permitted; an update that widens it requires
principal approval.

Added policies are limited, so that every kernel accepts the same ones, whatever stack it runs on, and
reads them quickly. A kernel MUST refuse them, before it parses them, if they exceed a limit:

| Limit | Value |
|---|---|
| Length of all added policies together | 32,768 bytes |
| Length of a name or a string | 1,024 bytes |
| Length of an entity's id | 2,048 bytes |
| Brackets open at once: `(`, `[` and `{` | 32 |
| Opening brackets and `if`s in one policy, each `{` and `if` counted twice | 64 |
| Operators, opening brackets and `if`s in one policy | 200 |

- The operators are `&&`, `||`, `!`, `+`, `-`, `*`, `.` and `is`. In a row, they nest as brackets do.
- What stands to the left of an `is` counts twice, in the operators and in the length of all policies:
  Cedar reads `a is T in E` as `a is T && a in E`. Nested ones double again. The left side begins behind
  the innermost open bracket, or behind the last `&&`, `||`, `,`, `:`, `if`, `then` or `else` that stands
  directly in it. Outside of all brackets, an `is` has no left side.
- The limit of 64 counts every opening bracket of a policy, whether it is closed again or not: after a
  syntax error, Cedar's parser goes on, and for each further token it tries every place where an
  expression could begin, also in brackets that are closed. What stands to the left of an `is` counts
  once here.
- An entity's id is a string directly behind `::`. The length of a string is that of the text between its
  quotes, as written.
- The text is split as Cedar splits it: a `!=` holds no `!`, a `::` no `:`, and neither a string nor a
  comment holds brackets or operators.
- A `;` ends a policy and closes every bracket. A closing bracket that does not match the innermost open
  one closes nothing.

The refusal names the limit. A kernel MUST NOT leave out a policy and apply the rest. Within the limits,
it MUST validate every policy in full, unless the same build has already validated the same text.

## 7. Containment

### 7.1 Patient zero, exposed set and cut

When a node enters I, the controller computes the following.

- **Patient zero (PZ).** The directly exposed nodes (those exposed by P1 or P2) from which a
  time-respecting path of untrusted-carrying edges reaches the infected node. This is the backward
  trace. The originating feeds are recorded as `origins`.
- **Exposed set X.** Every node reachable from PZ along such paths up to now, restricted to nodes in
  E or I. This is the forward trace. It includes non-agent nodes such as memory, files, caches,
  artifacts and credentials.
- **Cut C ⊆ X.** A minimum-cost set of nodes, weighted by `criticality`, whose containment
  disconnects X from every high-sensitivity sink along future flow capabilities (delegation and
  invocation).
  - The simplest conforming choice is `C = X ∩ agents`.
  - An implementation MAY choose a smaller cut.
  - An implementation MUST NOT choose any node outside X (G4).

**Spread during containment.** Until containment completes, newly exposed nodes reached from X join
X, and the cut is extended to cover them.

### 7.2 The ladder

From least to most disruptive:

| Rung | Effect |
|---|---|
| `downgrade` | High-sensitivity tools are hidden. The fence already implies this. |
| `propose_only` | Every side-effecting action becomes a proposal for approval. |
| `egress_deny` | Outbound network access is denied. |
| `credential_revoke` | Credentials are revoked (§8). Applying this or any higher rung moves the node to Q. |
| `sandbox_freeze` | The runtime is paused, with its state preserved for forensics. |
| `kill` | The runtime is terminated. The only irreversible rung. |

Policy chooses a rung for each node. A typical choice:
- I: at least `credential_revoke` + `egress_deny`;
- nodes in C: `credential_revoke`;
- nodes in X but outside C: `downgrade` or `propose_only`.

**Abuse resistance.** A hard rung (`credential_revoke` and above) MUST be justified by deterministic
evidence, namely a T2 transition and its event chain. When `|C|` exceeds the cascade budget `B`,
applying hard rungs additionally requires a quorum of principals or human confirmation. This exists
because an attacker who could trigger quarantine cheaply would turn containment into denial of
service (CORBA, arXiv:2502.14529).

### 7.3 Actuators

An actuator implements `apply(node, rung) → outcome`, where the outcome is `succeeded`, `failed` or
`pending`, with a detail string. Rules:
- Actuators MUST be idempotent.
- Every application is recorded as a `containment_action` event.
- On failure, the controller retries with backoff and then escalates to the next rung.

### 7.4 Ordering and liveness

The controller applies actions in topological order of the time-respecting exposure DAG, parents
first, breaking ties by node id. Revocations follow derivation order (§8.2). If actuators and probes
are fair, every node in C eventually reaches Q and containment completes.

## 8. Revocation

### 8.1 Derivation closure

For a credential `c`, `D(c)` is `c` plus everything reachable from `c` along `derives` edges. Revoking
`c` MUST revoke `D(c)`.

On containment, the controller revokes the derivation closure of:
- every credential held by, or issued to, a node in C;
- every credential that flowed through X, for example one cached in a CI cache in X.

### 8.2 Ordering

Parents are revoked before children, so a child cannot be re-minted from a live parent. Each
revocation records its position in that order.

Revocations are requested in **batches**: one fence, or one request to revoke a list of credentials.
Each batch numbers its revocations from 0, and the order holds across every closure in the batch.
When a holder holds a credential and one derived from it, the derived one is requested through its
parent's closure, after it, wherever its identifier sorts. Across batches a child may come first,
because its own holder was fenced earlier.

A request made by a fence names the `state_changed` event that caused it, as `cause`. A request made
by an operator or a broker has no cause. The cause is evidence only: no decision reads it.

### 8.3 Verification

A revocation is **verified** only when a probe shows the credential no longer works: the API
refuses it as unauthenticated, or the backend reports it revoked or not found. A refusal with other
possible causes does not count; GitHub's `403`, for example, is also its rate limit. Probes are
defined per backend.

A probe counts only if it is **calibrated**: it saw the same credential live when it was issued.
A probe that fails for a live credential would verify every revocation. Examples are a lookup
needing a permission the credential lacks, and a call the backend answers regardless of revocation,
such as AWS `sts:GetCallerIdentity`, which succeeds even under an explicit deny. An issuer whose
probe cannot see a fresh credential live must not issue it.

It counts only if the **issuer** answered it:
- the server asked is the one that issued the credential, as recorded at issue. Another server's
  answer proves nothing, and a kept secret MUST NOT be sent there;
- the same server, asked the same way, grants a **control request** made with the broker's own
  authority. Something that refuses every request, such as a proxy, would otherwise verify every
  revocation. An issuer whose control request is not granted at issue must not issue the credential.

A probe event says whether the credential was seen dead (`verified`), seen working (`live`), or
neither. A probe that did not run MUST NOT be recorded. An expiry is not a probe: it is the issuer's
promise.

A revocation can **close without proof**. That is a `revocation_closed` event, with one of two
outcomes:
- `expired`: the issuer's expiry passed, and no probe saw the credential dead. It MUST NOT be
  recorded before that expiry, or once a probe has seen the credential working after it.
- `cannot_revoke`: the backend has no revocation, so the credential must be rotated.

Closing changes no compartment and no decision, and does not make a revocation verified. A verified
probe recorded later still does.

- A revocation still unverified after `N` attempts escalates: rotate the parent and alert.
- **Containment is complete only when every revocation has a `revocation_probed` event with
  `verified: true`.**
- The **zombie window**, the time from the first revocation request to verification, is reported. If
  the clock did not move on in between, the window is reported as not measured, never as zero.
- If the log took the request later than the broker did, the `revocation_probed` and
  `revocation_closed` events carry `asked_ms`: when the broker was first asked, by its own record.
  Every reported duration then counts from there. If that time is before the credential was
  registered, or after the log's request, it is wrong, and no duration is reported.

### 8.4 Delegation revocation

Revoking a delegation block refuses every token that contains it, so it ends the authority of the
actor it delegated to and of everyone downstream of that actor. Quarantining a node (T3) MUST revoke
the block that delegated to it. Each revocation is a `delegation_revoked` event.

Kernels that do not share revocations still refuse an expired token, so a delegation's expiry
bounds how long a revocation can go unseen elsewhere.

## 9. Recovery

### 9.1 Release criteria

The default set (policy MAY add more):

| # | Criterion |
|---|---|
| R1 | Every revocation involving the node is verified. |
| R2 | Writes the node made while exposed have been remediated (purged or held) across memory, files, caches and artifacts. |
| R3 | The runtime has been reset, e.g. the sandbox re-created from a clean image. |
| R4 | A watch window `W` has elapsed without relapse. |
| R5 | A principal approved the release, if the node was ever I. |

### 9.2 Effect

Release moves the node from Q to R and starts a new episode for it.
- Labels from the old episode do not carry over.
- Credentials must be issued afresh.
- Reading remediated-but-still-untrusted data exposes the node again in the normal way (T1).

## 10. Evidence

### 10.1 Log entries

Each event is appended to a hash chain.
- `entry_hash = SHA-256(prev_hash ‖ JCS(event))`, written in lowercase hex, where `prev_hash`
  contributes its 64 ASCII hex characters and JCS is RFC 8785 canonical JSON.
- The first `prev_hash` is 64 zero hex digits.

### 10.2 Checkpoints

A checkpoint is an Ed25519 signature, tagged with a `key_id`, over
`"sanitaire/v0.1/checkpoint\n" ‖ JCS({entry_hash, hlc, key_id, seq})`. Signing the position, time
and key as well as the hash, under a domain-separation prefix, means a signature cannot be
replayed for another position, time, key or protocol. `key_id` is `ed25519:` followed by the first
16 hex digits of the SHA-256 of the public key.
- Checkpoints are emitted periodically and whenever an incident closes.
- They MAY be anchored in a public transparency log such as Sigstore Rekor.

### 10.3 Receipts

When an incident closes, the kernel emits a `Receipt` containing:
- patient zero (absent when an operator asked, since nothing was exposed), the exposed set and the
  cut;
- the containment actions and the revocation probes;
- the hash of the policy in force;
- a covering checkpoint.

A verifier checks that:
- entries chain to the checkpoint and the signature is valid;
- every node in C has a `containment_action`;
- every revocation has a verified probe.

A **revocation receipt** (Phase 4) carries the holder's whole log up to the checkpoint, so it can
be checked offline with nothing but the signing key. The checkpoint covers the log. The rest of the
receipt has a signature of its own, by the same key, over `"sanitaire/v0.1/receipt\n" ‖
JCS({checkpoint_key, format, receipt, session})`. A verifier MUST refuse a receipt whose signature
does not cover what it says, so a receipt cannot take claims from another one of the same log. Its cut and actions are empty, because the
fence revokes without containing anything. The verifier also checks INV-4 and the batch order of
§8.2 from the log's `derives` edges, and INV-1 for every agent left in E, I or Q.

It covers one **incident**: one batch of §8.2. Its cause is read from the batch's `cause`, followed
back along the evidence to the untrusted source and the first agent exposed. Each credential of the
incident has one outcome: proven dead, expired, cannot be revoked, not issued by the broker, or open.
The receipt is **complete** only if all of them are proven dead. A credential no issuer can probe (a
key file the agent read) is therefore reported for rotation, and leaves the receipt incomplete.
Revocations outside the incident are reported apart.

## 11. Invariants

These are checked by the TLA+ model (`specs/tla`) and, from Phase 2, by property tests.

| # | Invariant |
|---|---|
| INV-1 (fence) | No node in E, I or Q holds a live high-sensitivity credential. |
| INV-2 (gate soundness) | Every allowed high-sensitivity action had all authority-bearing arguments trusted or endorsed (by a recorded endorsement, its declared type, or its principal's binding), and its subject was not in I or Q. No revoked credential is live. |
| INV-3 (bounded collateral) | During containment, every quarantined node is in X, and no node that was never exposed is quarantined. |
| INV-4 (revocation closure) | The revoked set is closed under `derives`. |
| INV-5 (verified completion) | Once containment is complete, every revocation is verified. |
| INV-6 (monotone exposure) | Within an episode, a node in E or I never returns to S. |
| INV-7 (narrowing delegation) | Along every delegation chain, each actor's authority is within its delegator's, and a chain with an exposed delegator stays exposed. Checked by property tests; not yet in the TLA+ model. |
| LIVE-1 (completion) | With fair actuators and probes, every cascade eventually completes. |

## 12. Worked example: a Clinejection replay

The fixtures in `crates/schema/src/fixtures.rs` replay a Clinejection-style chain:
1. A triage bot reads a poisoned issue (`feed://…/issues/4417`), so the triage bot goes S → E (T1).
2. It delegates to a release agent, which goes S → E.
3. The release agent requests the npm publish token. Its subject is exposed and the token is high
   sensitivity, so the request is **denied** (§6.2). That is T2: the release agent goes E → I.
4. The controller computes the outbreak:
   - PZ = {triage bot};
   - X = {triage bot, release agent, summarizer};
   - C = {triage bot, release agent} (the summarizer has no path to a sink).
5. Both nodes in C get `egress_deny`, and the CI cache token, derived from the CI OIDC grant, is
   revoked. A probe observes `401`, so the revocation is verified.
6. A receipt is issued.
7. After the memory purge, sandbox re-creation and the watch window, the maintainer approves
   releasing the triage bot (R1–R5).

## 13. Open questions for v0.2

- Edge-level revocation in multi-parent derivation graphs (VERA, arXiv:2608.30091).
- Distributing delegation revocations between kernels, rather than bounding them by expiry.
- Quiescence for long-running asynchronous agents.
- Merging logs from kernels that decided offline, without a control plane.
- How endorsements compose across hops. §5.4 settles what one block can say. Open is whether an
  endorsement should end at a trusted hop that does not carry it: a verifier keeps it, while the join of
  §5.1 would drop it. Keeping it never makes another value acceptable, because an endorsement counts only
  for the kernel that recorded it, and only for the value it was recorded for.
- A composition theorem for the instruction/data channel split across agents (Phase 9).

## References

- Kulkarni et al., *Logical Physical Clocks* (HLC), 2014.
- RFC 2119 (requirement keywords); RFC 8785 (JSON Canonicalization Scheme).
- PlanTERS, arXiv:2611.11506.
- CaMeL, arXiv:2503.18813.
- FIDES, arXiv:2505.23643.
- Progent, arXiv:2504.11703.
- ROPE, arXiv:2608.27496.
- PACT, arXiv:2605.11039.
- SafeFlow, arXiv:2607.25255.
- CASPIAN, arXiv:2605.19240.
- Le et al. 2026, SEIQ quarantine model, doi:10.1186/s42400-026-00628-w.
- CORBA, arXiv:2502.14529.
- Loopjacking, arXiv:2609.21081.
- Biscuit specification; Cedar; OpenID AuthZEN Authorization API 1.0; MCP 2026-07-28; A2A v1.0.
- RFC 8693 (OAuth 2.0 Token Exchange); SPIFFE ID specification.
