@id("no-email-for-bob")
forbid (principal == Sanitaire::Agent::"spiffe://example.org/agent/bob", action == Sanitaire::Action::"call_tool", resource == Sanitaire::Tool::"tool://mail/send");

@id("review-deploys")
@escalate("true")
forbid (principal, action == Sanitaire::Action::"call_tool", resource == Sanitaire::Tool::"tool://ci/deploy")
when { context.compartment == "susceptible" };
