// The normative sink rule (§6.2 of specs/semantics/semantics-v0.1.md) as Cedar policies.
//
// The kernel computes every fact in `context` and evaluates these policies together with any extra
// policies from its configuration. A matching `forbid` always beats a `permit`, and the forbids
// below cover every case the rule denies, so extra policies can narrow the rule but never widen it.
// A forbid annotated @escalate("true") asks a human instead of denying, but only when every policy
// behind the denial is annotated that way.

@id("quarantined")
forbid (principal, action, resource)
when { context.compartment == "quarantined" };

@id("infected")
forbid (principal, action, resource)
when { context.compartment == "infected" && context.sensitivity == "high" };

// The fence (§4.3): in coarse mode an exposed subject loses every high-sensitivity sink.
@id("fence")
forbid (principal, action, resource)
when {
  context.compartment == "exposed" &&
  context.sensitivity == "high" &&
  !context.refined
};

@id("untrusted-authority")
forbid (principal, action, resource)
when {
  context.sensitivity == "high" &&
  context.authority == "untrusted" &&
  !(context.escalate &&
    (context.compartment == "susceptible" || context.compartment == "recovered"))
};

@id("untrusted-authority-escalate")
@escalate("true")
forbid (principal, action, resource)
when {
  context.sensitivity == "high" &&
  context.authority == "untrusted" &&
  context.escalate &&
  (context.compartment == "susceptible" || context.compartment == "recovered")
};

@id("confidentiality")
forbid (principal, action, resource)
when { !context.confidentiality_ok };

// Delegation (§5.5): a subject acts only within the authority delegated to it. Never escalated:
// approving one action must not widen what a principal delegated.
@id("outside-delegation")
forbid (principal, action, resource)
when { !context.in_scope };

@id("low-sink")
permit (principal, action, resource)
when { context.sensitivity == "low" };

@id("high-sink")
permit (principal, action, resource)
when {
  context.sensitivity == "high" &&
  context.authority != "untrusted" &&
  (context.compartment == "susceptible" ||
   context.compartment == "recovered" ||
   (context.compartment == "exposed" && context.refined))
};
