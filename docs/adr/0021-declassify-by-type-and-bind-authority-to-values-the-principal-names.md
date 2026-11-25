---
title: "ADR-0021: Declassify by type, and bind authority to values the principal names"
description: An exposed agent's untrusted argument stands for a refined sink when the kernel finds its value of a low-capacity type the operator declared for that argument, or bound to that exact value by the principal's signed delegation. The kernel checks both on the value itself and records each acceptance as an endorsement of that one decision.
---

**Status:** accepted · 2026-11-25

## Context
- **Label creep is the design's main weakness.** Once an agent reads anything untrusted, every
  argument it writes is untrusted, and refined mode refuses it at every high-sensitivity sink. "The
  Limits of Information-Flow Control Enforcement for Agentic Systems" (arXiv:2611.10395, November
  2026) finds the utility lost tracks the system's topology, and concludes that declassification is
  needed: design alone cannot remove it.
- **Endorsement existed, but on the adapter's word.** Semantics §5.3 already lets deterministic
  validators endorse named fields of an untrusted value for one sink until an expiry. The kernel
  recorded whatever an adapter said a validator had accepted; it never saw the value. A
  compromised or buggy adapter could endorse anything.
- **Prior art splits checking from promoting.**
  - FIDES (arXiv:2505.23643) pairs labels with types ordered by capacity (bool, enum, string).
  - APPA (arXiv:2607.24625) warns that passing a schema validates a value but does not promote it.
  - PACT (arXiv:2605.11039) scopes trust to argument roles.
  - ROPE (arXiv:2608.27496), APPA and multi-CaMeL (arXiv:2610.05640) all concede that an attacker
    can still steer among the values a rule accepts.
- **Values that trace to the user are what keep an exposed agent working.**
  - ROPE matches whole values in trusted text.
  - CapLite (arXiv:2611.17115) matches a request-wide set, after normalizing in ways that can merge
    distinct URLs.
  - CaMeL (arXiv:2503.18813) tracks data flow in an interpreter.
  - None binds values in a signed, delegable capability, and multi-CaMeL shows provenance laundered
    across agent boundaries.
- **Canonical forms can differ from what a sink receives.** RFC 8785 writes numbers as doubles, so
  `9007199254740993` and `9007199254740992` share a canonical form while a sink receives the exact
  digits.

## Decision
- **Types belong to sinks, declared by operators.** A sink profile may give an authority-bearing
  argument a low-capacity type:
  - `boolean`;
  - `one_of`: at most 256 scalars, compared exactly;
  - `integer` with both bounds, within ±2^53;
  - `date`;
  - `semver`;
  - `pattern`: a whole-string match, at most 128 bytes.

  The operator chooses the type so that any value of it is harmless at the sink. The model, a
  tool's own description and an agent never set types.
- **The kernel checks the value itself.** Arguments may carry their JSON value. The kernel:
  - derives the value's reference itself (`sha256:` over RFC 8785 canonical JSON);
  - refuses a reference that disagrees with the value;
  - checks an untrusted argument against its declared type, accepting it only if the value
    conforms;
  - never records the value.
- **A principal binds values in its delegation.** The authority block of a delegation token may
  carry bindings: within a grant, an action, a resource pattern, an argument, and the references
  of the values bound to it.
  - An argument bound to the value it carries stands for that sink, exposed agent or not, while the
    delegation is in force. A list, such as several recipients, is bound when every element is.
  - Only the authority block binds; a hop carrying a binding is outside the vocabulary and refused.
  - Narrowed grants narrow the bindings, and revocation ends them.
  - Bindings travel with the delegation chain, so a sub-agent that receives narrowed authority keeps
    the principal's bound values, and no agent in between can add one.
- **Exact or nothing.** The only numbers a referenced value may hold are integers within ±2^53,
  written without a fraction or exponent. Any other number (an integer beyond 2^53, a literal like
  `1.00000000000000000001` that reads as `1`) can stand for something its double does not, so a
  value holding one has no reference: it is neither typed nor bound. The gateway forwards the request it parsed, so the server receives the value the
  kernel checked.
- **Each acceptance is a declassification on the record.** An enforced decision that is not a
  denial is followed by one `endorsement_granted` event per argument accepted by type or binding.
  The event names:
  - the value's reference;
  - the type (`type:{…}`), or `delegation` with the principal as approver;
  - the sink and the argument.

  Its identifier names the decision, and it expired before it was made (at causal time zero), so
  it covers that decision alone, and the same history records it the same way.
  Evaluations record nothing. The decision's reasons say `typed:<arguments>` or `bound:<arguments>`.
- **Integrity only.** A type never lowers confidentiality: bits leaked through a few per call add up
  over calls.

## Consequences
- **An exposed agent keeps working where it is safe to.** It can still deploy to a listed region,
  publish under a listed tag, and email the address its principal named. It cannot follow a page's
  instructions outside those values.
- **Steering among accepted values remains.** An attacker can choose which listed region, or which
  bound address. Types and bindings must be ones whose every member is acceptable. The threat model
  records it as residual.
- **Adapters must pass values.** The gateway passes every argument's JSON, so its relay, its AuthZEN
  API, and the agentgateway and ContextForge plugins (which ask through that API) all type values.
  The guard's built-in sinks declare no types yet.
- **Bindings reach a gateway in the delegation token a caller presents.** The plugins do not pass
  delegation tokens yet, so callers behind agentgateway and ContextForge get types, not bindings.
- **No budget on repeated acceptances.** A sink that accepts typed values accepts them on every
  call. A rate or budget per caller, against CaMeL's warning about chaining allowed pieces, is not
  done.
