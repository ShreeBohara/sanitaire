//! The gate (§6): the normative sink rule, evaluated as Cedar policies.
//!
//! The kernel reduces every request to a small set of [`Facts`] and asks Cedar for a verdict. The
//! baseline policies (`policy/baseline.cedar`) encode the sink rule; [`reference_verdict`] states
//! the same rule directly in Rust, and the test suite checks that the two agree on every one of
//! the finitely many fact combinations. Operators may add policies, but the baseline's `forbid`
//! policies cover everything the rule denies, so additions can only narrow it.

use std::{collections::BTreeSet, fmt::Write as _, str::FromStr};

use cedar_policy::{
    Authorizer, Context, Decision, Effect, Entities, EntityId, EntityTypeName, EntityUid, PolicyId,
    PolicySet, Request, RestrictedExpression, Schema, ValidationMode, Validator,
};
use sanitaire_schema::{GateAction, NodeId, Seiqr, Sensitivity, Verdict};

use crate::{KernelError, label::Standing, policy_text};

/// The baseline policies, embedded at compile time.
pub const BASELINE_POLICIES: &str = include_str!("../policy/baseline.cedar");

/// The Cedar schema the policies are validated against, in Cedar's schema language.
pub const CEDAR_SCHEMA: &str = include_str!("../policy/sanitaire.cedarschema");

/// The same schema in Cedar's JSON format, which is what the kernel loads: it parses several
/// times faster, which matters to callers that start a kernel per process (`sanitaire guard`
/// starts one per tool call). A test keeps it equal to [`CEDAR_SCHEMA`].
pub const CEDAR_SCHEMA_JSON: &str = include_str!("../policy/sanitaire.cedarschema.json");

/// Identifier reported when no policy matched and Cedar denied by default.
pub const DEFAULT_DENY: &str = "default-deny";

/// Size of the gate's input space: every combination of [`Facts`].
pub const FACT_COMBINATIONS: usize = 480;

/// Upper bound on the evaluations one narrowing check may perform (per policy set), so a policy
/// text that names thousands of entities fails cleanly instead of stalling the kernel.
pub const MAX_NARROWING_EVALUATIONS: usize = 2_000_000;

/// Everything the sink rule depends on (§6.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Facts {
    /// The subject's compartment. For `mint_credential` it is the worse of the minter's and the
    /// recipient's (§6.4).
    pub compartment: Seiqr,
    /// The sink's sensitivity.
    pub sensitivity: Sensitivity,
    /// Whether the sink uses refined mode.
    pub refined: bool,
    /// The weakest standing of any authority-bearing argument.
    pub authority: Standing,
    /// Whether the sink accepts the confidentiality of every argument.
    pub confidentiality_ok: bool,
    /// Whether the sink escalates untrusted authority for clean subjects.
    pub escalate: bool,
    /// Whether the action is within the authority delegated to the subject (§5.5). A subject that
    /// was never given a delegation is unrestricted by this fact.
    pub in_scope: bool,
}

impl Facts {
    /// Every possible combination of facts: the gate's entire input space.
    pub fn all() -> impl Iterator<Item = Self> {
        const COMPARTMENTS: [Seiqr; 5] = [
            Seiqr::Susceptible,
            Seiqr::Exposed,
            Seiqr::Infected,
            Seiqr::Quarantined,
            Seiqr::Recovered,
        ];
        const STANDINGS: [Standing; 3] =
            [Standing::Trusted, Standing::Endorsed, Standing::Untrusted];
        COMPARTMENTS.into_iter().flat_map(|compartment| {
            [Sensitivity::Low, Sensitivity::High]
                .into_iter()
                .flat_map(move |sensitivity| {
                    STANDINGS.into_iter().flat_map(move |authority| {
                        [false, true].into_iter().flat_map(move |refined| {
                            [false, true]
                                .into_iter()
                                .flat_map(move |confidentiality_ok| {
                                    [false, true].into_iter().flat_map(move |escalate| {
                                        [false, true].into_iter().map(move |in_scope| Self {
                                            compartment,
                                            sensitivity,
                                            refined,
                                            authority,
                                            confidentiality_ok,
                                            escalate,
                                            in_scope,
                                        })
                                    })
                                })
                        })
                    })
                })
        })
    }

    /// Whether a denial with these facts is the lethal trifecta that moves an exposed subject to
    /// infected (T2, §4.2): an exposed subject reached for a high-sensitivity sink and was fenced,
    /// or offered an untrusted authority-bearing argument.
    #[must_use]
    pub fn is_trifecta(&self) -> bool {
        self.compartment == Seiqr::Exposed
            && self.sensitivity == Sensitivity::High
            && (!self.refined || self.authority == Standing::Untrusted)
    }

    fn context(&self) -> Result<Context, KernelError> {
        let string = |value: &str| RestrictedExpression::new_string(value.to_owned());
        Context::from_pairs([
            (
                "compartment".to_owned(),
                string(compartment_name(self.compartment)),
            ),
            (
                "sensitivity".to_owned(),
                string(match self.sensitivity {
                    Sensitivity::Low => "low",
                    Sensitivity::High => "high",
                }),
            ),
            (
                "refined".to_owned(),
                RestrictedExpression::new_bool(self.refined),
            ),
            (
                "authority".to_owned(),
                string(match self.authority {
                    Standing::Trusted => "trusted",
                    Standing::Endorsed => "endorsed",
                    Standing::Untrusted => "untrusted",
                }),
            ),
            (
                "confidentiality_ok".to_owned(),
                RestrictedExpression::new_bool(self.confidentiality_ok),
            ),
            (
                "escalate".to_owned(),
                RestrictedExpression::new_bool(self.escalate),
            ),
            (
                "in_scope".to_owned(),
                RestrictedExpression::new_bool(self.in_scope),
            ),
        ])
        .map_err(|error| KernelError::Policy(error.to_string()))
    }
}

/// The compartment's name as it appears in policies and events.
#[must_use]
pub fn compartment_name(compartment: Seiqr) -> &'static str {
    match compartment {
        Seiqr::Susceptible => "susceptible",
        Seiqr::Exposed => "exposed",
        Seiqr::Infected => "infected",
        Seiqr::Quarantined => "quarantined",
        Seiqr::Recovered => "recovered",
    }
}

/// The sink rule (§6.2), written directly from the table in the semantics. The Cedar baseline
/// must agree with it on every input; it exists so that agreement can be tested.
#[must_use]
pub fn reference_verdict(facts: &Facts) -> Verdict {
    use Seiqr::{Exposed, Infected, Quarantined, Recovered, Susceptible};
    let clean = matches!(facts.compartment, Susceptible | Recovered);
    let high = facts.sensitivity == Sensitivity::High;
    let untrusted = facts.authority == Standing::Untrusted;
    let hard_deny = facts.compartment == Quarantined
        || (facts.compartment == Infected && high)
        || (facts.compartment == Exposed && high && !facts.refined)
        || (high && untrusted && !(facts.escalate && clean))
        || !facts.confidentiality_ok
        || !facts.in_scope;
    if hard_deny {
        Verdict::Deny
    } else if high && untrusted {
        // Only clean subjects on escalating sinks reach here.
        Verdict::Escalate
    } else {
        Verdict::Allow
    }
}

/// The gate's answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ruling {
    /// The verdict.
    pub verdict: Verdict,
    /// Identifiers of the policies that determined it, sorted.
    pub policies: Vec<String>,
}

#[derive(Debug, Clone)]
struct Types {
    agent: EntityTypeName,
    tool: EntityTypeName,
    credential: EntityTypeName,
    action: EntityTypeName,
}

impl Types {
    fn new() -> Result<Self, KernelError> {
        let parse = |name: &str| {
            EntityTypeName::from_str(name).map_err(|error| KernelError::Policy(error.to_string()))
        };
        Ok(Self {
            agent: parse("Sanitaire::Agent")?,
            tool: parse("Sanitaire::Tool")?,
            credential: parse("Sanitaire::Credential")?,
            action: parse("Sanitaire::Action")?,
        })
    }

    fn uid(name: &EntityTypeName, id: &str) -> EntityUid {
        EntityUid::from_type_name_and_id(name.clone(), EntityId::new(id))
    }
}

/// Which Cedar entity type a sink maps to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SinkType {
    /// Tools and MCP servers (`call_tool`).
    Tool,
    /// Credentials and grants (`request_credential`, `mint_credential`).
    Credential,
}

fn action_name(action: GateAction) -> &'static str {
    match action {
        GateAction::CallTool => "call_tool",
        GateAction::RequestCredential => "request_credential",
        GateAction::MintCredential => "mint_credential",
    }
}

/// The policy set in force: the baseline plus validated extra policies.
#[derive(Debug, Clone)]
pub struct PolicyEngine {
    policies: PolicySet,
    extra: String,
    types: Types,
    authorizer: Authorizer,
}

impl PolicyEngine {
    /// The baseline combined with `extra` Cedar policies.
    ///
    /// Extra policies are identified as `extra:<@id>` (or `extra:policyN` without an `@id`
    /// annotation). Every policy must validate against the Cedar schema in strict mode, and their
    /// text must keep to the limits of §6.6.
    ///
    /// # Errors
    /// Fails if the text exceeds a limit, or a policy does not parse or validate.
    pub fn new(extra: &str) -> Result<Self, KernelError> {
        policy_text::read(extra, || {
            let engine = Self::parse(extra)?;
            engine.validate()?;
            Ok(engine)
        })
    }

    /// The baseline combined with `extra`, parsed but not validated against the schema: for
    /// policies this kernel build validated before (see [`crate::Kernel::policy_key`]).
    /// Validation is deterministic, and the schema is most of what building an engine costs.
    ///
    /// # Errors
    /// Fails if the text exceeds a limit or a policy does not parse.
    pub(crate) fn unvalidated(extra: &str) -> Result<Self, KernelError> {
        policy_text::read(extra, || Self::parse(extra))
    }

    fn parse(extra: &str) -> Result<Self, KernelError> {
        let mut policies = PolicySet::new();
        add_policies(&mut policies, BASELINE_POLICIES, None)?;
        add_policies(&mut policies, extra, Some("extra:"))?;
        Ok(Self {
            policies,
            extra: extra.to_owned(),
            types: Types::new()?,
            authorizer: Authorizer::new(),
        })
    }

    fn validate(&self) -> Result<(), KernelError> {
        let schema = Schema::from_json_str(CEDAR_SCHEMA_JSON)
            .map_err(|error| KernelError::Policy(error.to_string()))?;
        let validation = Validator::new(schema).validate(&self.policies, ValidationMode::Strict);
        if validation.validation_passed() {
            return Ok(());
        }
        // Cedar reports errors in hash order; sort them so the message is deterministic.
        let mut errors = validation
            .validation_errors()
            .map(ToString::to_string)
            .collect::<Vec<_>>();
        errors.sort();
        let mut message = String::from("policies failed validation:");
        for error in errors {
            let _ = write!(message, " {error};");
        }
        Err(KernelError::Policy(message))
    }

    /// The extra policies' source text.
    #[must_use]
    pub fn extra(&self) -> &str {
        &self.extra
    }

    /// Asks Cedar for a verdict.
    ///
    /// # Errors
    /// Fails if the request cannot be built or a policy errors during evaluation. Callers must
    /// treat an error as a denial.
    pub fn evaluate(
        &self,
        subject: &NodeId,
        action: GateAction,
        resource: &NodeId,
        facts: &Facts,
    ) -> Result<Ruling, KernelError> {
        let resource_type = match action {
            GateAction::CallTool => &self.types.tool,
            GateAction::RequestCredential | GateAction::MintCredential => &self.types.credential,
        };
        let request = Request::new(
            Types::uid(&self.types.agent, &subject.0),
            Types::uid(&self.types.action, action_name(action)),
            Types::uid(resource_type, &resource.0),
            facts.context()?,
            None,
        )
        .map_err(|error| KernelError::Policy(error.to_string()))?;
        let response = self
            .authorizer
            .is_authorized(&request, &self.policies, &Entities::empty());
        if let Some(error) = response.diagnostics().errors().next() {
            return Err(KernelError::Policy(error.to_string()));
        }
        let determining = response
            .diagnostics()
            .reason()
            .collect::<BTreeSet<&PolicyId>>();
        let policies = if determining.is_empty() {
            vec![DEFAULT_DENY.to_owned()]
        } else {
            determining.iter().map(ToString::to_string).collect()
        };
        let verdict = match response.decision() {
            Decision::Allow => Verdict::Allow,
            Decision::Deny => {
                let escalate = !determining.is_empty()
                    && determining.iter().all(|id| {
                        self.policies.policy(id).is_some_and(|policy| {
                            policy.effect() == Effect::Forbid
                                && policy.annotation("escalate") == Some("true")
                        })
                    });
                if escalate {
                    Verdict::Escalate
                } else {
                    Verdict::Deny
                }
            }
        };
        Ok(Ruling { verdict, policies })
    }

    /// Checks whether replacing the extra policies with `proposed` would only narrow what is
    /// permitted, where `deny` < `escalate` < `allow`. Returns examples of requests it would widen.
    ///
    /// The check is exhaustive, and therefore complete: every fact ranges over a finite set the
    /// kernel itself produces, entities have no attributes or hierarchy, so a policy can only tell
    /// apart entities it names, and the check enumerates every named entity plus one fresh entity
    /// of each type to stand for all the rest.
    ///
    /// # Errors
    /// Fails if `proposed` exceeds a limit, does not parse or validate, or evaluation fails.
    pub fn check_narrowing(
        &self,
        proposed: &str,
        known: &[(NodeId, Option<SinkType>)],
    ) -> Result<Vec<String>, KernelError> {
        let candidate = Self::new(proposed)?;
        let mut subjects = BTreeSet::from([NodeId("sanitaire:fresh-subject".to_owned())]);
        let mut sinks = BTreeSet::from([
            (NodeId("sanitaire:fresh-tool".to_owned()), SinkType::Tool),
            (
                NodeId("sanitaire:fresh-credential".to_owned()),
                SinkType::Credential,
            ),
        ]);
        for (id, sink) in known {
            match sink {
                Some(sink) => sinks.insert((id.clone(), *sink)),
                None => subjects.insert(id.clone()),
            };
        }
        for engine in [self, &candidate] {
            for (type_name, id) in engine.named_entities() {
                match type_name.as_str() {
                    "Sanitaire::Agent" => subjects.insert(NodeId(id)),
                    "Sanitaire::Tool" => sinks.insert((NodeId(id), SinkType::Tool)),
                    "Sanitaire::Credential" => sinks.insert((NodeId(id), SinkType::Credential)),
                    _ => false,
                };
            }
        }
        let requests = subjects.len().saturating_mul(
            sinks
                .iter()
                .map(|(_, sink_type)| match sink_type {
                    SinkType::Tool => 1,
                    SinkType::Credential => 2,
                })
                .sum::<usize>(),
        );
        if requests.saturating_mul(FACT_COMBINATIONS) > MAX_NARROWING_EVALUATIONS {
            return Err(KernelError::Policy(format!(
                "an exhaustive narrowing check over {} subjects and {} sinks is too large; \
                 split the update or name fewer entities",
                subjects.len(),
                sinks.len()
            )));
        }
        let rank = |verdict: Verdict| match verdict {
            Verdict::Deny => 0,
            Verdict::Escalate => 1,
            Verdict::Allow | Verdict::Transform => 2,
        };
        let mut widened = Vec::new();
        for subject in &subjects {
            for (sink, sink_type) in &sinks {
                let actions: &[GateAction] = match sink_type {
                    SinkType::Tool => &[GateAction::CallTool],
                    SinkType::Credential => {
                        &[GateAction::RequestCredential, GateAction::MintCredential]
                    }
                };
                for &action in actions {
                    for facts in Facts::all() {
                        let before = self.evaluate(subject, action, sink, &facts)?.verdict;
                        let after = candidate.evaluate(subject, action, sink, &facts)?.verdict;
                        if rank(after) > rank(before) {
                            widened.push(format!(
                                "{} {} {} with {facts:?}: {before:?} -> {after:?}",
                                subject.0,
                                action_name(action),
                                sink.0
                            ));
                            if widened.len() == 5 {
                                return Ok(widened);
                            }
                        }
                    }
                }
            }
        }
        Ok(widened)
    }

    /// Every `(entity type, id)` literal any policy names.
    fn named_entities(&self) -> BTreeSet<(String, String)> {
        self.policies
            .policies()
            .flat_map(|policy| policy.entity_literals())
            .map(|entity| {
                (
                    entity.type_name().to_string(),
                    entity.id().unescaped().to_owned(),
                )
            })
            .collect()
    }
}

/// Parses `text` and adds each policy under its `@id` annotation (or its position), prefixed.
fn add_policies(set: &mut PolicySet, text: &str, prefix: Option<&str>) -> Result<(), KernelError> {
    let parsed =
        PolicySet::from_str(text).map_err(|error| KernelError::Policy(error.to_string()))?;
    if parsed.templates().next().is_some() {
        return Err(KernelError::Policy(
            "policy templates are not supported".to_owned(),
        ));
    }
    for policy in parsed.policies() {
        let name = policy
            .annotation("id")
            .map_or_else(|| policy.id().to_string(), ToOwned::to_owned);
        let id = PolicyId::new(format!("{}{name}", prefix.unwrap_or_default()));
        set.add(policy.new_id(id))
            .map_err(|error| KernelError::Policy(error.to_string()))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn subject() -> NodeId {
        NodeId("spiffe://example.org/agent/a".into())
    }

    #[test]
    fn the_json_schema_is_the_cedar_schema() {
        let (fragment, _) =
            cedar_policy::SchemaFragment::from_cedarschema_str(CEDAR_SCHEMA).unwrap();
        let from_source: serde_json::Value =
            serde_json::from_str(&fragment.to_json_string().unwrap()).unwrap();
        let committed: serde_json::Value = serde_json::from_str(CEDAR_SCHEMA_JSON).unwrap();
        assert_eq!(
            committed,
            from_source,
            "policy/sanitaire.cedarschema.json is stale; replace it with:\n{}",
            serde_json::to_string_pretty(&from_source).unwrap()
        );
    }

    fn sink() -> NodeId {
        NodeId("tool://git/push".into())
    }

    #[test]
    fn the_cedar_baseline_agrees_with_the_reference_rule_on_every_input() {
        let engine = PolicyEngine::new("").unwrap();
        let mut checked = 0;
        for facts in Facts::all() {
            let ruling = engine
                .evaluate(&subject(), GateAction::CallTool, &sink(), &facts)
                .unwrap();
            assert_eq!(ruling.verdict, reference_verdict(&facts), "{facts:?}");
            checked += 1;
        }
        assert_eq!(checked, FACT_COMBINATIONS);
    }

    #[test]
    fn extra_permits_cannot_widen_the_baseline() {
        let engine = PolicyEngine::new("").unwrap();
        let widened = engine
            .check_narrowing("permit (principal, action, resource);", &[])
            .unwrap();
        assert!(widened.is_empty(), "{widened:?}");
    }

    #[test]
    fn a_forbid_narrows_and_removing_it_widens() {
        let forbid = r#"@id("no-push") forbid (principal, action, resource == Sanitaire::Tool::"tool://git/push");"#;
        let base = PolicyEngine::new("").unwrap();
        assert!(base.check_narrowing(forbid, &[]).unwrap().is_empty());
        let strict = PolicyEngine::new(forbid).unwrap();
        let widened = strict.check_narrowing("", &[]).unwrap();
        assert!(
            widened
                .iter()
                .any(|example| example.contains("tool://git/push"))
        );
    }

    #[test]
    fn a_narrowing_check_covers_entities_named_anywhere_in_a_condition() {
        let strict = PolicyEngine::new(
            r#"forbid (principal, action, resource) when {
                if [principal, Sanitaire::Agent::"agent://a"].contains(principal)
                then resource in [Sanitaire::Tool::"tool://b", Sanitaire::Tool::"tool://c"]
                else resource == Sanitaire::Credential::"credential://d"
            };"#,
        )
        .unwrap();
        let named = strict.named_entities();
        for (kind, id) in [
            ("Agent", "agent://a"),
            ("Tool", "tool://b"),
            ("Tool", "tool://c"),
            ("Credential", "credential://d"),
        ] {
            let entity = (format!("Sanitaire::{kind}"), id.to_owned());
            assert!(named.contains(&entity), "{entity:?} in {named:?}");
        }
        let widened = strict.check_narrowing("", &[]).unwrap();
        assert!(widened.iter().any(|example| example.contains("tool://b")));
    }

    #[test]
    fn an_escalating_forbid_turns_a_deny_into_an_escalation() {
        let engine = PolicyEngine::new(
            r#"@id("ask") @escalate("true") forbid (principal, action, resource) when { context.sensitivity == "high" };"#,
        )
        .unwrap();
        let facts = Facts {
            compartment: Seiqr::Susceptible,
            sensitivity: Sensitivity::High,
            refined: false,
            authority: Standing::Trusted,
            confidentiality_ok: true,
            escalate: false,
            in_scope: true,
        };
        let ruling = engine
            .evaluate(&subject(), GateAction::CallTool, &sink(), &facts)
            .unwrap();
        assert_eq!(ruling.verdict, Verdict::Escalate);
        assert_eq!(ruling.policies, vec!["extra:ask".to_owned()]);
    }

    #[test]
    fn an_oversized_narrowing_check_fails_cleanly() {
        let engine = PolicyEngine::new("").unwrap();
        let known = (0..400)
            .map(|i| (NodeId(format!("agent://{i}")), None))
            .chain((0..400).map(|i| (NodeId(format!("tool://{i}")), Some(SinkType::Tool))))
            .collect::<Vec<_>>();
        assert!(matches!(
            engine.check_narrowing("", &known),
            Err(KernelError::Policy(message)) if message.contains("too large")
        ));
    }

    #[test]
    fn invalid_policies_are_rejected() {
        assert!(
            PolicyEngine::new("permit (principal, action, resource) when { context.nope };")
                .is_err()
        );
        assert!(PolicyEngine::new("this is not cedar").is_err());
    }
}
