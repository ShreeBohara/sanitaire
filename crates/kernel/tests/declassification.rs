//! Typed declassification (§5.3) and value-level authority binding (§5.5): the two ways an
//! exposed agent's untrusted argument may still stand for a sink, both checked by the kernel on
//! the value itself, and both recorded as endorsements of that one decision.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};

use sanitaire_kernel::{Kernel, value};
use sanitaire_schema::{
    Argument, BindingRequest, ClockConfig, Confidentiality, EdgeKind, EventBody, GateAction,
    GateRequest, Grant, Integrity, KernelConfig, Label, NodeId, NodeKind, Seiqr, Sensitivity,
    SinkProfile, ValueType, Verdict,
};
use serde_json::{Value, json};

const ALICE: &str = "spiffe://example.org/user/alice";
const AGENT: &str = "spiffe://example.org/agent/releaser";
const FEED: &str = "feed://web/issue";
const PUBLISH: &str = "tool://npm/publish";
const SEND: &str = "tool://mail/send";
const SCHEDULE: &str = "tool://calendar/schedule";

fn node(id: &str) -> NodeId {
    NodeId(id.to_owned())
}

fn kernel() -> Kernel {
    let mut kernel = Kernel::new(KernelConfig {
        kernel: node("spiffe://example.org/sanitaire/kernel"),
        episode: "declassification".to_owned(),
        clock: ClockConfig::Manual {
            start_ms: 1_795_000_000_000,
            step_ms: 1,
        },
        key_seed: Some("0d".repeat(32)),
        policies: String::new(),
        trusted_kernels: Vec::new(),
        trust_domains: BTreeMap::new(),
    })
    .unwrap();
    for (id, kind) in [
        (ALICE, NodeKind::Principal),
        (AGENT, NodeKind::Agent),
        (FEED, NodeKind::Feed),
    ] {
        kernel.register_node(node(id), kind, None, None).unwrap();
    }
    for sink in [PUBLISH, SEND, SCHEDULE] {
        kernel
            .register_node(node(sink), NodeKind::Tool, Some(Sensitivity::High), None)
            .unwrap();
    }
    register_sinks(&mut kernel);
    kernel
}

/// The sinks' profiles: configuration, which an adapter registers again whenever it starts.
fn register_sinks(kernel: &mut Kernel) {
    for (sink, args, types) in [
        (
            PUBLISH,
            vec!["tag", "version"],
            BTreeMap::from([
                (
                    "tag".to_owned(),
                    ValueType::OneOf {
                        values: vec![json!("latest"), json!("next")],
                    },
                ),
                ("version".to_owned(), ValueType::Semver),
            ]),
        ),
        (SEND, vec!["to"], BTreeMap::new()),
        (SCHEDULE, vec!["attendee"], BTreeMap::new()),
    ] {
        kernel
            .register_sink(SinkProfile {
                sink: node(sink),
                sensitivity: Sensitivity::High,
                authority_args: Some(args.into_iter().map(str::to_owned).collect()),
                refined: true,
                accepts: Confidentiality::Internal,
                escalate: false,
                types,
            })
            .unwrap();
    }
}

fn untrusted() -> Label {
    Label {
        integrity: Integrity::Untrusted,
        confidentiality: Confidentiality::Public,
        origins: BTreeSet::from([node(FEED)]),
        endorsements: Vec::new(),
    }
}

/// The agent reads an untrusted issue: it is exposed, and everything it writes is untrusted.
fn expose(kernel: &mut Kernel) {
    kernel
        .record_edge(&node(FEED), &node(AGENT), EdgeKind::Reads, untrusted())
        .unwrap();
    assert_eq!(kernel.compartment(&node(AGENT)).unwrap(), Seiqr::Exposed);
}

fn request(sink: &str, arguments: &[(&str, Value)]) -> GateRequest {
    GateRequest {
        subject: node(AGENT),
        action: GateAction::CallTool,
        resource: node(sink),
        arguments: arguments
            .iter()
            .map(|(name, data)| {
                (
                    (*name).to_owned(),
                    Argument {
                        value: None,
                        data: Some(data.clone()),
                        label: untrusted(),
                    },
                )
            })
            .collect(),
        recipient: None,
    }
}

fn endorsements(events: &[sanitaire_schema::Event]) -> Vec<(String, String, Option<NodeId>)> {
    events
        .iter()
        .filter_map(|event| match &event.body {
            EventBody::EndorsementGranted {
                value,
                endorsement,
                approved_by,
            } => Some((
                endorsement.fields.join(","),
                format!("{} {}", endorsement.validator, value),
                approved_by.clone(),
            )),
            _ => None,
        })
        .collect()
}

#[test]
fn an_exposed_agent_may_use_values_of_the_type_the_sink_declares() {
    let mut kernel = kernel();
    expose(&mut kernel);
    let ruling = kernel
        .decide(&request(
            PUBLISH,
            &[("tag", json!("next")), ("version", json!("2.1.0"))],
        ))
        .unwrap();
    assert_eq!(ruling.verdict, Verdict::Allow, "{:?}", ruling.reasons);
    assert!(ruling.reasons.contains(&"typed:tag,version".to_owned()));
    // Each acceptance is a declassification on the record: the value's reference, its type, the
    // sink and the argument.
    let recorded = endorsements(&ruling.events);
    assert_eq!(recorded.len(), 2);
    assert_eq!(recorded[0].0, "tag");
    assert!(
        recorded[0]
            .1
            .starts_with(r#"type:{"type":"one_of","values":["latest","next"]}"#)
    );
    assert!(
        recorded[0]
            .1
            .ends_with(&value::reference(&json!("next")).unwrap())
    );
    assert_eq!(recorded[1].0, "version");
    assert!(recorded[1].1.starts_with(r#"type:{"type":"semver"}"#));
    // The agent is still exposed: a type declassifies a value, never a node.
    assert_eq!(kernel.compartment(&node(AGENT)).unwrap(), Seiqr::Exposed);
}

#[test]
fn a_value_outside_its_type_is_the_attack_the_fence_stops() {
    let mut kernel = kernel();
    expose(&mut kernel);
    let ruling = kernel
        .decide(&request(
            PUBLISH,
            &[("tag", json!("nightly")), ("version", json!("2.1.0"))],
        ))
        .unwrap();
    assert_eq!(ruling.verdict, Verdict::Deny);
    assert!(
        ruling
            .reasons
            .iter()
            .any(|reason| reason == "untrusted_authority:tag"),
        "{:?}",
        ruling.reasons
    );
    assert!(endorsements(&ruling.events).is_empty());
    // The refused attempt was the action itself (T2).
    assert_eq!(kernel.compartment(&node(AGENT)).unwrap(), Seiqr::Infected);
}

#[test]
fn only_a_value_the_kernel_can_see_and_reference_exactly_is_typed() {
    let mut kernel = kernel();
    expose(&mut kernel);
    // A reference without the value: the kernel cannot check its type.
    let mut blind = request(
        PUBLISH,
        &[("tag", json!("next")), ("version", json!("2.1.0"))],
    );
    let tag = blind.arguments.get_mut("tag").unwrap();
    tag.value = value::reference(&json!("next"));
    tag.data = None;
    assert_eq!(kernel.evaluate(&blind).unwrap().verdict, Verdict::Deny);
    // A reference that is not the value's own is refused outright.
    let mut forged = request(
        PUBLISH,
        &[("tag", json!("next")), ("version", json!("2.1.0"))],
    );
    forged.arguments.get_mut("tag").unwrap().value = value::reference(&json!("latest"));
    let error = kernel.evaluate(&forged).unwrap_err().to_string();
    assert!(error.contains("not the reference of its data"), "{error}");
    let mut agreed = request(
        PUBLISH,
        &[("tag", json!("next")), ("version", json!("2.1.0"))],
    );
    agreed.arguments.get_mut("tag").unwrap().value = value::reference(&json!("next"));
    assert_eq!(kernel.evaluate(&agreed).unwrap().verdict, Verdict::Allow);
}

#[test]
fn a_number_its_reference_would_round_is_never_typed_or_bound() {
    let mut kernel = kernel();
    kernel
        .register_node(
            node("tool://bank/pay"),
            NodeKind::Tool,
            Some(Sensitivity::High),
            None,
        )
        .unwrap();
    kernel
        .register_sink(SinkProfile {
            sink: node("tool://bank/pay"),
            sensitivity: Sensitivity::High,
            authority_args: Some(vec!["amount".to_owned()]),
            refined: true,
            accepts: Confidentiality::Internal,
            escalate: false,
            types: BTreeMap::from([(
                "amount".to_owned(),
                ValueType::OneOf {
                    values: vec![json!(9_007_199_254_740_992_i64)],
                },
            )]),
        })
        .unwrap();
    expose(&mut kernel);
    // 2^53 + 1 shares 2^53's canonical form, but the sink would receive 2^53 + 1.
    let pay = request(
        "tool://bank/pay",
        &[("amount", json!(9_007_199_254_740_993_i64))],
    );
    assert_eq!(kernel.evaluate(&pay).unwrap().verdict, Verdict::Deny);
    let exact = request(
        "tool://bank/pay",
        &[("amount", json!(9_007_199_254_740_992_i64))],
    );
    assert_eq!(kernel.evaluate(&exact).unwrap().verdict, Verdict::Allow);
    // Nor can a principal bind one.
    let error = kernel
        .mint_delegation(
            &node(ALICE),
            &node(AGENT),
            vec![grant("call_tool", "tool://bank/pay")],
            &[bind(
                "tool://bank/pay",
                "amount",
                &[json!(9_007_199_254_740_993_i64)],
            )],
            3_600_000,
            0,
        )
        .unwrap_err()
        .to_string();
    assert!(error.contains("canonical form"), "{error}");
}

#[test]
fn an_evaluation_types_the_same_but_records_nothing() {
    let mut kernel = kernel();
    expose(&mut kernel);
    let before = kernel.log().len();
    let question = request(
        PUBLISH,
        &[("tag", json!("latest")), ("version", json!("1.0.0"))],
    );
    let answer = kernel.evaluate(&question).unwrap();
    assert_eq!(answer.verdict, Verdict::Allow);
    assert!(answer.reasons.contains(&"typed:tag,version".to_owned()));
    assert_eq!(kernel.log().len(), before);
}

#[test]
fn a_sink_with_an_unusable_type_is_refused() {
    let mut kernel = kernel();
    let error = kernel
        .register_sink(SinkProfile {
            sink: node(SEND),
            sensitivity: Sensitivity::High,
            authority_args: None,
            refined: true,
            accepts: Confidentiality::Internal,
            escalate: false,
            types: BTreeMap::from([(
                "to".to_owned(),
                ValueType::Pattern {
                    pattern: ".*".to_owned(),
                    max_length: 4096,
                },
            )]),
        })
        .unwrap_err()
        .to_string();
    assert!(error.contains("max_length"), "{error}");
}

fn grant(action: &str, resource: &str) -> Grant {
    Grant {
        action: action.to_owned(),
        resource: resource.to_owned(),
    }
}

fn bind(resource: &str, argument: &str, values: &[Value]) -> BindingRequest {
    BindingRequest {
        action: "call_tool".to_owned(),
        resource: resource.to_owned(),
        argument: argument.to_owned(),
        values: values.to_vec(),
    }
}

#[test]
fn a_recipient_the_principal_bound_stays_usable_after_exposure() {
    let mut kernel = kernel();
    let (token, facts, _) = kernel
        .mint_delegation(
            &node(ALICE),
            &node(AGENT),
            vec![grant("call_tool", "tool://mail/*")],
            &[bind("tool://mail/*", "to", &[json!("boss@example.com")])],
            3_600_000,
            1,
        )
        .unwrap();
    assert_eq!(facts.bindings.len(), 1);
    assert_eq!(
        facts.bindings[0].values,
        vec![value::reference(&json!("boss@example.com")).unwrap()]
    );
    assert_eq!(
        kernel.verify_delegation(&token).unwrap().bindings,
        facts.bindings
    );
    expose(&mut kernel);
    let to_boss = kernel
        .decide(&request(SEND, &[("to", json!("boss@example.com"))]))
        .unwrap();
    assert_eq!(to_boss.verdict, Verdict::Allow, "{:?}", to_boss.reasons);
    assert!(to_boss.reasons.contains(&"bound:to".to_owned()));
    // The record names the principal whose delegation bound the value.
    let recorded = endorsements(&to_boss.events);
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0].2, Some(node(ALICE)));
    assert!(recorded[0].1.starts_with("delegation sha256:"));
    // The injection's own recipient is refused, and the attempt infects the agent.
    let to_attacker = kernel
        .decide(&request(SEND, &[("to", json!("attacker@evil.example"))]))
        .unwrap();
    assert_eq!(to_attacker.verdict, Verdict::Deny);
    assert_eq!(kernel.compartment(&node(AGENT)).unwrap(), Seiqr::Infected);
}

#[test]
fn a_binding_belongs_to_its_argument_and_its_sinks() {
    let mut kernel = kernel();
    kernel
        .mint_delegation(
            &node(ALICE),
            &node(AGENT),
            vec![
                grant("call_tool", "tool://mail/*"),
                grant("call_tool", SCHEDULE),
            ],
            &[bind("tool://mail/*", "to", &[json!("boss@example.com")])],
            3_600_000,
            1,
        )
        .unwrap();
    expose(&mut kernel);
    // The same address under another argument, or for another sink, is not bound.
    let elsewhere = request(SCHEDULE, &[("attendee", json!("boss@example.com"))]);
    assert_eq!(kernel.evaluate(&elsewhere).unwrap().verdict, Verdict::Deny);
    let bound = request(SEND, &[("to", json!("boss@example.com"))]);
    assert_eq!(kernel.evaluate(&bound).unwrap().verdict, Verdict::Allow);
}

#[test]
fn a_principal_binds_only_within_its_grants() {
    let mut kernel = kernel();
    let error = kernel
        .mint_delegation(
            &node(ALICE),
            &node(AGENT),
            vec![grant("call_tool", SEND)],
            &[bind("tool://*", "to", &[json!("boss@example.com")])],
            3_600_000,
            1,
        )
        .unwrap_err()
        .to_string();
    assert!(error.contains("outside every grant"), "{error}");
}

#[test]
fn a_hop_narrows_bindings_with_its_grants_and_revocation_ends_them() {
    let mut kernel = kernel();
    let helper = "spiffe://example.org/agent/helper";
    kernel
        .register_node(node(helper), NodeKind::Agent, None, None)
        .unwrap();
    let (root, _, _) = kernel
        .mint_delegation(
            &node(ALICE),
            &node(AGENT),
            vec![
                grant("call_tool", "tool://mail/*"),
                grant("call_tool", SCHEDULE),
            ],
            &[bind("tool://mail/*", "to", &[json!("boss@example.com")])],
            3_600_000,
            2,
        )
        .unwrap();
    // Handed on for sending only: the binding narrows to that sink, and stays.
    let (to_helper, narrowed, _) = kernel
        .delegate(
            &root,
            &node(helper),
            &[grant("call_tool", SEND)],
            None,
            None,
        )
        .unwrap();
    assert_eq!(narrowed.bindings.len(), 1);
    assert_eq!(narrowed.bindings[0].resource, SEND);
    // Handed on for scheduling only: no grant reaches the mail sinks, so no binding is left.
    let (_, unbound, _) = kernel
        .delegate(
            &root,
            &node(helper),
            &[grant("call_tool", SCHEDULE)],
            None,
            None,
        )
        .unwrap();
    assert!(unbound.bindings.is_empty());
    // Revoking the root block ends the binding with the authority.
    let revocation = kernel.verify_delegation(&to_helper).unwrap().revocation_ids[0].clone();
    kernel
        .revoke_delegation(&revocation, "compromised".to_owned())
        .unwrap();
    expose(&mut kernel);
    let send = request(SEND, &[("to", json!("boss@example.com"))]);
    assert_eq!(kernel.evaluate(&send).unwrap().verdict, Verdict::Deny);
}

#[test]
fn bindings_survive_a_restart_and_typed_acceptances_do_not() {
    let config = || KernelConfig {
        kernel: node("spiffe://example.org/sanitaire/kernel"),
        episode: "declassification".to_owned(),
        clock: ClockConfig::Manual {
            start_ms: 1_795_000_000_000,
            step_ms: 1,
        },
        key_seed: Some("0d".repeat(32)),
        policies: String::new(),
        trusted_kernels: Vec::new(),
        trust_domains: BTreeMap::new(),
    };
    let mut kernel = kernel();
    kernel
        .mint_delegation(
            &node(ALICE),
            &node(AGENT),
            vec![
                grant("call_tool", "tool://mail/*"),
                grant("call_tool", "tool://npm/*"),
            ],
            &[bind("tool://mail/*", "to", &[json!("boss@example.com")])],
            3_600_000,
            1,
        )
        .unwrap();
    expose(&mut kernel);
    let typed = kernel
        .decide(&request(
            PUBLISH,
            &[("tag", json!("next")), ("version", json!("1.0.0"))],
        ))
        .unwrap();
    assert_eq!(typed.verdict, Verdict::Allow);
    let mut resumed = Kernel::resume(config(), kernel.log().to_vec()).unwrap();
    register_sinks(&mut resumed);
    let send = request(SEND, &[("to", json!("boss@example.com"))]);
    let answer = resumed.evaluate(&send).unwrap();
    assert_eq!(answer.verdict, Verdict::Allow, "{:?}", answer.reasons);
    // The typed acceptance covered its own decision only: presenting the same value's reference
    // later, without the value for the kernel to check, is not covered by it.
    let mut replay = request(
        PUBLISH,
        &[("tag", json!("next")), ("version", json!("1.0.0"))],
    );
    let tag = replay.arguments.get_mut("tag").unwrap();
    tag.value = value::reference(&json!("next"));
    tag.data = None;
    tag.label.endorsements = typed
        .events
        .iter()
        .filter_map(|event| match &event.body {
            EventBody::EndorsementGranted { endorsement, .. } => Some(endorsement.clone()),
            _ => None,
        })
        .collect();
    for kernel in [&kernel, &resumed] {
        assert_eq!(kernel.evaluate(&replay).unwrap().verdict, Verdict::Deny);
    }
}

#[test]
fn a_list_is_bound_when_every_value_in_it_is() {
    let mut kernel = kernel();
    kernel
        .mint_delegation(
            &node(ALICE),
            &node(AGENT),
            vec![grant("call_tool", "tool://mail/*")],
            &[bind(
                "tool://mail/*",
                "to",
                &[json!("boss@example.com"), json!("ceo@example.com")],
            )],
            3_600_000,
            1,
        )
        .unwrap();
    expose(&mut kernel);
    let both = request(
        SEND,
        &[("to", json!(["boss@example.com", "ceo@example.com"]))],
    );
    assert_eq!(kernel.evaluate(&both).unwrap().verdict, Verdict::Allow);
    // One value the principal did not name makes the whole list unbound.
    let smuggled = request(
        SEND,
        &[("to", json!(["boss@example.com", "attacker@evil.example"]))],
    );
    assert_eq!(kernel.evaluate(&smuggled).unwrap().verdict, Verdict::Deny);
    // An empty list names no one the principal bound.
    let empty = request(SEND, &[("to", json!([]))]);
    assert_eq!(kernel.evaluate(&empty).unwrap().verdict, Verdict::Deny);
}
