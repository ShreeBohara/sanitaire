---
title: The provenance kernel
description: How the Rust kernel decides, what it guarantees, how it is verified, and how fast it is.
---

The kernel (`crates/kernel`) is the part of Sanitaire that every other component calls. It runs
in-process, next to the agent, and answers one question in microseconds: may this action proceed?
It keeps the contact graph, each node's compartment, and a signed record of everything it decided.
Section numbers (§) refer to [semantics v0.1](/docs/specs/semantics/semantics-v0.1).

## Modules

| Module | Responsibility | Spec |
|---|---|---|
| `clock` | Hybrid logical clock; rejects remote timestamps more than 60 s ahead | §2.3 |
| `graph` | Contact graph, incremental time-respecting exposure, epochs, derivation closure | §2, §5.2, §8.1 |
| `label` | The label lattice and the endorsement check | §5 |
| `value` | Value references, and the low-capacity types an untrusted value may be declassified by | §5.3 |
| `gate` | Facts, the Cedar baseline, the reference sink rule, the narrowing check | §6 |
| `policy_text` | Holds the text of added policies to its limits, before Cedar reads it | §6.6 |
| `evidence` | RFC 8785 hash chain and Ed25519 checkpoints | §10 |
| `blocks` | Decodes a token's blocks, and refuses one that is over a limit or carries anything but facts, before any signature | §5.4 |
| `token` | Biscuit provenance tokens: labels that cross a process boundary | §5.4 |
| `delegation` | Biscuit delegation tokens: authority narrowed at every hop | §5.5 |
| `kernel` | Compartment transitions T1–T4, the fence, the JSON API | §4 |
| `conformance` | Vectors that pin observable behavior across runtimes | — |

## How a decision is made

1. **Profile.** The sink's registered profile gives its sensitivity, authority-bearing arguments,
   refined mode, accepted confidentiality and escalation. An unregistered sink gets the most
   restrictive default: high sensitivity, every argument authority-bearing, public data only.
2. **Standing.** Each authority-bearing argument is *trusted*, *endorsed* or *untrusted*. An
   endorsement counts only if the kernel recorded it (labels are written by adapters, so an
   endorsement merely claimed in a label proves nothing), it is bound to this exact value, it names
   this sink and argument, and it has not expired. An untrusted argument also stands in two more
   ways, both checked on the value itself:
   - **bound:** its principal's delegation binds this argument of this sink to this value, or the
     value is a list and the delegation binds every element of it (§5.5);
   - **typed:** the sink's profile declares a low-capacity type for it, and the value is of that
     type (§5.3).

   Both need the argument's value or an exact reference to it. The kernel derives the reference
   (`sha256:` over the value's RFC 8785 canonical JSON) itself, refuses a reference that disagrees
   with the value, and gives none to a value holding any number but an integer within ±2^53
   written as one: its canonical form could round it, or stand for a decimal it does not equal.
3. **Facts.** Compartment, sensitivity, refined mode, the weakest standing, whether every
   argument's confidentiality is accepted, and escalation. Refined mode never applies to
   credentials, because holding authority while exposed is exactly what the fence forbids.
4. **Cedar.** The facts become the request context for the baseline policies plus any extra
   policies. The verdict is allow, deny, or escalate when every policy behind a denial is annotated
   `@escalate("true")`.
5. **Record.** The decision is appended to the evidence log. Every argument accepted by type or
   binding is recorded after it as an `endorsement_granted` event for that decision alone (named
   validator `type:{…}` or `delegation`, with the principal as approver). If an exposed subject was
   denied a high-sensitivity sink (the lethal trifecta), it moves to *infected* (T2) and the fence
   requests revocation of every high-sensitivity credential it holds, with their derivation
   closure.

A decision is a pure function of the facts and the policy, so replaying the same requests from the
same configuration reproduces the log byte for byte. The property tests check exactly that.

`evaluate` runs steps 1 to 4 and stops: it returns the verdict without recording anything,
moving any node between compartments or advancing the clock. A caller uses it to ask a human for
an approval *before* submitting an action. Submitting an exposed subject's unapproved
high-sensitivity action would make it infected (step 5) before anyone could answer. The property
tests check that `evaluate` predicts every `decide` exactly and leaves the log untouched.

## Exposure

Data on an edge is untrusted if its label says so, if it came from a feed, or if it left a node
that was already exposed. Only flows of data carry exposure (`delegates`, `reads`, `writes`,
`publishes`; not `invokes` or `derives`), and only nodes that hold data can become exposed (agents,
memory, repos, files, caches, artifacts, packages; not principals, feeds, tools or credentials).

Exposure travels only along time-respecting paths: an edge `u → v` at time `t` carries it only if
`u` was exposed strictly before `t`. The kernel keeps each node's earliest exposure time and
updates it incrementally. Inserting an edge relaxes earliest-arrival times forward from its
destination, so edges may arrive in any order (as they will when logs from several kernels are
merged) and the result is the same. A released node starts a new epoch, and exposure is tracked
per epoch.

Three implementations must agree on every random temporal graph, with edges inserted in random
order: the incremental algorithm, a single pass over the edges in time order, and a two-rule
Datalog program (written with `ascent`) that restates §5.2 directly. The Datalog program is the
executable specification; the incremental algorithm is what runs (see
[ADR-0012](/docs/adr/0012-verify-engines-against-executable-specifications)).

## The gate as Cedar

`crates/kernel/policy/baseline.cedar` encodes the sink rule of §6.2. Its `forbid` policies cover
every case the rule denies, and in Cedar a matching `forbid` always beats a `permit`, so extra
policies from the configuration can narrow the rule but never widen it.

Two checks keep the policies honest:
- **Exhaustive equivalence.** The gate's input space is finite: 5 compartments × 2 sensitivities
  × 3 standings × 2 × 2 × 2 = 240 combinations. A test evaluates all of them and compares Cedar
  with `reference_verdict`, the same rule written directly in Rust.
- **Narrowing.** `check_policies` decides whether a policy update only narrows what is permitted.
  It enumerates every entity the policies name, one fresh entity per type, every action and all
  240 fact combinations. The check is **complete**, not sampled. Every context attribute ranges
  over a finite set the kernel itself produces. Entities have no attributes or hierarchy, so a
  policy can only distinguish entities it names, and one fresh entity stands for all the others.
  If the schema ever gains entity attributes, the check must move to SMT-based analysis
  (`cedar-policy-symcc`).

### Limits on added policies

Cedar works through a policy recursively. So the kernel limits what is added to the baseline, before Cedar
reads it:

| Limit | Value |
|---|---|
| Length of all added policies together | 32,768 bytes |
| Length of a name or a string | 1,024 bytes |
| Length of an entity's id, as in `Sanitaire::Agent::"…"` | 2,048 bytes |
| Brackets open at once: `(`, `[` and `{` | 32 |
| Opening brackets and `if`s in one policy, each `{` and `if` counted twice | 64 |
| Operators, opening brackets and `if`s in one policy | 200 |

The operators are `&&`, `||`, `!`, `+`, `-`, `*`, `.` and `is`. What stands to the left of an `is` counts
twice in the operators and in the length, because Cedar reads `a is T in E` as `a is T && a in E`. What
strings and comments hold does not count as brackets or operators.

Brackets and `if`s have a limit of their own as well. After a syntax error, Cedar's parser goes on: for each
further token, it tries every place where an expression could begin. Only brackets and `if`s add such places,
and a bracket does so even when it is closed.

If anything exceeds a limit, the kernel accepts none of the added policies. The error names the limit, and
the line unless the whole text is too long. A long condition can be made shorter:
- Split it at `||`: two `forbid` policies mean the same as one.
- Use a set: `resource in [Sanitaire::Tool::"tool://a", Sanitaire::Tool::"tool://b"]`.

Policies load on a thread with a stack of its own. Decisions run on the caller's: an optimized build decided
every policy we tried at the limits with 1.6 MiB of stack, an unoptimized one with 14 MiB. With less, the
kernel may return an error instead of a decision, and nothing is allowed
([ADR-0028](/docs/adr/0028-limit-how-deeply-an-added-policy-may-nest)).

## Resuming from the log

The evidence log is enough to rebuild a kernel. `Kernel::resume(config, entries)` verifies the
chain, then replays each event's effect on state without emitting anything:
- registered nodes;
- recorded flows, which recompute exposure;
- transitions, which must start from the compartment the earlier events produced;
- allowed credential requests (holdings), endorsements, requested revocations and releases.

New entries continue the same chain, and the clock resumes after the last logged timestamp even if
the wall clock has stepped backwards. An entry from another kernel or episode, timestamps that do
not increase, or a transition that contradicts the history refuse to resume: a log edited and
re-hashed by someone without the checkpoint key still fails if it contradicts itself. Sink
profiles are configuration, not events, so the caller registers them again.

`Kernel::resume_trusted` checks only sequence numbers and hash links, not each entry's hash. It is
for a log that only the caller can write and that it verifies fully elsewhere. Recomputing every
hash dominates the cost of resuming a long log: 1,800 entries take 23 ms to verify and about 3 ms
to parse and replay. A property test requires a kernel resumed from another's log, by either
method, to reach the same state and produce the same effects for every later operation.

`Kernel::snapshot` serializes the state after the log's latest entry, so that a later process can
resume from it and replay only the entries after it
(`KernelBuilder::resume_from_snapshot(snapshot, base, tail)`). A snapshot is a cache, never a
record. It names the kernel build that wrote it (`Kernel::BUILD`, a hash of the kernel's sources
and policies) and no other build reads it. It is authenticated with HMAC-SHA256 under a key derived
from the key seed, and it must follow the given entry: the same sequence number and hash, with a
tail that continues that entry and replays cleanly. Whatever fails, the caller replays the log. A
second property test requires a kernel resumed from a snapshot taken anywhere in a random history to
be the kernel a full replay rebuilds. `sanitaire guard` resumes long sessions this way and short
ones with `resume_trusted`
([ADR-0014](/docs/adr/0014-resume-from-a-snapshot-that-is-only-a-cache)).

Validating the policies against the Cedar schema is most of what building a kernel costs in a
fresh process. `Kernel::policy_key(policies)` names this build's validation of exactly those
policies. A caller that stores the key passes it to `KernelBuilder::validated_policies`, which skips
validation when the key matches and validates when it does not.

Resuming, snapshots and policy keys are Rust APIs for now. The bindings will gain them when a
Python or Node caller needs them.

## Revocation

The fence (§4.3) requests revocation of every high-sensitivity credential a node holds when it
becomes exposed, infected or quarantined, together with everything derived from it (§8.1). Each
request is a `revocation_requested` event, numbered within its batch. The order holds across the
whole batch, not just within each credential's closure: a holder that holds a credential and one
derived from it gets the parent requested first and the child through the parent's closure, however
their identifiers sort. A bug where the fence walked a holder's credentials in sort order showed up
as a flaky ordering failure in the broker's receipt check. The `fence-order` conformance vector now
pins the behavior for every binding.

Three operations serve a broker (see [the authority plane](/docs/authority)):

| Operation | What it does |
|---|---|
| `revoke` (`Kernel::revoke`, `Kernel::revoke_all`) | Requests revocation of credentials and their closures on an operator's or broker's behalf, as one batch, without fencing anyone. Members already requested are skipped, so asking twice records nothing |
| `record_probe` (`Kernel::record_probe`) | Records what a probe of a revoked credential saw, whether that proves it dead, and whether it was still working. Refused unless the credential's revocation was requested; resuming a log rejects a probe that comes before its request |
| `close_revocation` (`Kernel::close_revocation`) | Records that a revocation ended without proof: the credential expired first, or cannot be revoked. Refused before the request, and as expired before the expiry. It changes no state and no decision |

The kernel never talks to a secret backend. It records what was requested and what was proven, so
INV-5 (completion only once every revocation is verified) can be checked from the log alone.

## Delegation

A delegation token (§5.5, [ADR-0017](/docs/adr/0017-delegate-authority-as-biscuit-chains-the-verifier-combines))
carries authority along `delegates` edges. The principal's kernel mints it for a first agent with
some grants, an expiry and a depth limit. Each time an agent hands its authority on, its kernel
appends a hop it co-signs with the delegator's compartment, optionally narrowing the grants, the
expiry or the depth.

| Operation | What it does |
|---|---|
| `mint_delegation` | A principal delegates to an agent: records the `delegates` edge and a `delegated` event, and returns the token and its facts |
| `delegate` | The token's current actor hands its authority on, narrowed or not. The hop says whether the delegator was exposed, and the `delegates` edge exposes the delegate here if so. Refused for a quarantined delegator or a used-up depth |
| `verify_delegation` | The facts a token carries: principal, chain, hops, grants left, expiry, depth left, exposure, revocation identifiers, and the chain as an RFC 8693 `act` claim |
| `accept_delegation` | A token from another kernel: registers the delegator if needed, records the `delegates` edge (untrusted when the chain is exposed, so T1 exposes the actor), and bounds the actor's authority |
| `revoke_delegation` | Refuses every token containing a block, and ends the authority of every agent whose chain contains it. Quarantine (T3) does this for the block that delegated to the quarantined node |

A principal can also bind authority-bearing arguments to exact values when it mints:
`bindings` on `mint_delegation`, each an action and resource pattern within a grant, an argument,
and the values. The token carries their references. An argument bound to the value it carries
stands for that sink even after the agent is exposed: the address the principal asked for is still
reachable, the one an injected page supplied is not. A list, such as several recipients, is bound
when every element is. Only the authority block binds; a hop that carries a binding is refused, and
narrowed grants narrow the bindings with them.

The gate checks delegated authority as a Cedar fact, `in_scope`. The baseline's
`outside-delegation` forbid denies an action outside the subject's latest delegation. It also
denies every action once that delegation expires or loses a block. An agent never delegated to is
unrestricted.

Grants intersect across blocks, so no hop widens anything, a kernel's own hops included. Blocks
carry facts only, and the verifier combines them in Rust, not Datalog. A block a holder appends
without a kernel's signature makes the token invalid, and so does anything outside the vocabulary.
`trust_domains` in the configuration binds a SPIFFE trust domain to the kernel keys allowed to mint,
or co-sign hops, for it. Identifiers with the `spiffe` scheme must be valid SPIFFE IDs anywhere in
the kernel.

The key that signs each block's successor is derived from the key seed, the episode, the next log
position and the request, so the same history mints the same token. That is what lets the
`delegation` conformance vector pin tokens byte for byte. Its later steps take the tokens earlier
steps minted (`bind`, resolved by `sanitaire conformance fill`).

## Evidence and tokens

Every event is appended to a hash chain: `entry_hash = SHA-256(prev_hash ‖ JCS(event))`, with JCS
per RFC 8785. A checkpoint signs `"sanitaire/v0.1/checkpoint\n" ‖ JCS({entry_hash, hlc, key_id,
seq})`, so a signature cannot be replayed for another position, time, key or protocol. The
checkpoint key and the token key are derived from one seed with domain separation, so they are
independent.

A provenance token is a Biscuit. The minting kernel writes the label into the authority block; a
forwarding kernel appends its own facts as a third-party block signed with its key. Verification
reads facts only from the authority block and from third-party blocks signed by trusted kernels.
Anyone holding a token can append ordinary blocks, and their facts are ignored. That is safe: the
facts that matter cannot be removed, and an appended block could otherwise forge an endorsement.
A block that carries rules, checks, scopes or public keys makes the whole token invalid. The kernel
decodes each block from the token's protobuf encoding and reads the facts from there. It never runs
Biscuit's Datalog engine, so no Datalog from a token's holder ever runs.

What a token holds is checked before its signatures, because a holder can append validly signed blocks:

| Limit | Value |
|---|---|
| Length of the token as text | 524,288 characters |
| Blocks | 64, and 17 in a delegation |
| Keys that the blocks name | Ed25519 only |
| Facts in one block | 900 |
| Strings in one symbol table | 4,096 |
| Text the facts name | 4 MiB |

A delegation has limits on its grants and bindings too: 64 grants in a block and 256 bound values, at most
512 grants left after a hop, and at most 4 MiB of text in the bindings once they are narrowed to those
grants. The kernel holds the tokens it issues to all of these limits
([ADR-0027](/docs/adr/0027-limit-what-a-token-may-hold-before-verifying-it-and-run-no-datalog)).

An automated review caught that a time budget had once been the only thing bounding a holder's
Datalog. The first fix read blocks back through Biscuit's printer, which does not escape names or
strings, so a rule named `ok(1); //` printed as a fact and a comment and got through. Reading the
encoding closes that. Tokens are read only in their binary form, and a test keeps it so.

## Bindings: one JSON boundary

Every binding exposes the same two calls: construct a kernel from a JSON `KernelConfig`, and
`handle` a JSON `ApiRequest` to get a JSON `ApiResponse` (see
[ADR-0011](/docs/adr/0011-one-json-boundary-for-every-binding)). The typed APIs are thin layers
over types generated from the same JSON Schema.

```python
from sanitaire import Kernel

kernel = Kernel({"kernel": "spiffe://example.org/kernel", "episode": "demo"})
kernel.call({"op": "register_node", "node": "spiffe://example.org/agent/a", "kind": "agent"})
response = kernel.call({"op": "exposure"})
```

| Runtime | Package | Built with |
|---|---|---|
| Python ≥ 3.12 | `sanitaire` (`sanitaire._kernel`) | PyO3 0.30 and maturin; abi3; declared safe for free-threaded Python |
| Node | `@sanitaire/kernel` | napi-rs 3 |
| Browser and WASI | — | Blocked: see below |
| Rust | `sanitaire-kernel` | — |

## How it is verified

| Check | What it establishes |
|---|---|
| Unit tests | Clock, lattice, graph, gate, evidence and token behavior, including tampering |
| Exhaustive gate check | Cedar baseline = reference rule on all 240 inputs |
| Property tests | Lattice laws; incremental = single pass = Datalog; the forensic trace = maintained exposure; monotone exposure (INV-6); under random operation sequences: the fence (INV-1), gate soundness (INV-2), only §4.2 transitions, failed operations change nothing, `evaluate` predicts `decide`, the log verifies, replay is byte-identical, and a kernel resumed from the log or from a snapshot behaves like the original |
| Non-vacuity witnesses | Random operations really reach every transition, revocations, and allowed high-sensitivity actions, so the properties are not passing vacuously |
| Conformance vectors | `conformance/vectors/*.json`: the Rust, Python and Node runtimes reproduce every response exactly |
| Fuzzing | `fuzz/`: API requests, policies, log entries, whole tokens, and blocks signed by a token's holder, a stranger or a trusted kernel (`just fuzz <target>`), started by hand; CI checks that the targets compile |
| TLA+ | The cascade protocol itself (`specs/tla`) |

## Performance

Measured on an Apple M3 Pro with `just latency`. CI does not gate on these numbers.

| Measure | Result | Phase 2 target |
|---|---|---|
| Cedar evaluation | p50 5.2 µs, p99 7.3 µs | — |
| Full decision, including the evidence-log entry | p50 18.9 µs, p99 48 µs | p99 < 100 µs |
| Exposure recompute, 100,000 nodes and 500,000 edges | 10.5 ms | < 50 ms |
| Incremental edge insertion | 311 ns per edge | — |
| Forensic trace from 100 feeds over the same graph (`cargo bench`) | 2.9 ms | — |
| Exhaustive narrowing check for a one-line update (`cargo bench`) | 17.6 ms | — |

## Known limits

- The graph handles out-of-order edges, but the API has no way yet to ingest events from another
  kernel. Merging logs arrives with the control plane (Phase 7).
- The kernel only *requests* revocations; the fence's name the backend `unassigned`. The
  [broker](/docs/authority) performs them and checks the result. Only credentials obtained through
  `request_credential` count as held.
- Provenance tokens are bearer tokens that grow with every hop, up to the limits above.
  Proof-of-possession binding is Phase 4 design work.
- The narrowing check refuses updates that would need more than two million evaluations; such an
  update has to be split.
- The in-process evidence log grows without bound, and resuming replays all of it. Shipping it to
  the control plane and truncating it after a checkpoint is Phase 7 work.
- The kernel loads its Cedar schema from `policy/sanitaire.cedarschema.json`, which parses several
  times faster than the schema language; a test keeps it equal to `policy/sanitaire.cedarschema`.
- The Kani proof harness for the gate is not done.
- Typed declassification has no budget: a sink that accepts typed values accepts them on every
  call. The guard's built-in sinks declare no types yet, and its delegations bind no values.
- **No WebAssembly build yet.** napi-rs 3 can build the same crate for `wasm32-wasip1-threads`, but
  `biscuit-auth` 6.0 (the latest stable release) does not compile for WASI: on any `wasm32` target it
  switches to a browser-only clock that needs `wasm-bindgen`. 7.0 narrows that switch to
  `wasm32-unknown-unknown`. An experiment with that one-line change patched in passed every
  conformance vector under WASI. It also showed the build needs `emnapi` 2.x, because Rust 1.100's
  wasi-libc uses the wasi-sdk 34 futex ABI. The build is wired in once `biscuit-auth` 7 is stable.
