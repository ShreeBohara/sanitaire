//! Delegation across kernels and across restarts (§5.5, §8.4).
//!
//! A token minted and handed on in one kernel must mean the same in a kernel that trusts it, and
//! a kernel resumed from its log, or from a snapshot, must bound every agent's authority exactly
//! as the kernel that wrote the log did.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;

use sanitaire_kernel::{Kernel, KernelBuilder, label::bottom};
use sanitaire_schema::{
    ClockConfig, EdgeKind, GateAction, GateRequest, Grant, Integrity, KernelConfig, Label, NodeId,
    NodeKind, Seiqr, Verdict,
};

fn node(id: &str) -> NodeId {
    NodeId(id.to_owned())
}

fn config(kernel: &str, seed: &str) -> KernelConfig {
    KernelConfig {
        kernel: node(kernel),
        episode: "delegation".to_owned(),
        clock: ClockConfig::Manual {
            start_ms: 1_795_000_000_000,
            step_ms: 1,
        },
        key_seed: Some(seed.repeat(32)),
        policies: String::new(),
        trusted_kernels: Vec::new(),
        trust_domains: BTreeMap::new(),
    }
}

fn grant(action: &str, resource: &str) -> Grant {
    Grant {
        action: action.to_owned(),
        resource: resource.to_owned(),
    }
}

fn call(kernel: &mut Kernel, subject: &str, tool: &str) -> Verdict {
    kernel
        .decide(&GateRequest {
            subject: node(subject),
            action: GateAction::CallTool,
            resource: node(tool),
            arguments: BTreeMap::new(),
            recipient: None,
        })
        .unwrap()
        .verdict
}

fn register(kernel: &mut Kernel, nodes: &[(&str, NodeKind)]) {
    for (id, kind) in nodes {
        kernel.register_node(node(id), *kind, None, None).unwrap();
    }
}

const ALICE: &str = "spiffe://example.org/user/alice";
const PLANNER: &str = "spiffe://example.org/agent/planner";
const CODER: &str = "spiffe://partner.net/agent/coder";
const READ: &str = "tool://repo/read";
const PUSH: &str = "tool://repo/push";
const FEED: &str = "feed://web/page";

/// A planner on example.org's kernel that hands narrower authority to a coder on partner.net's.
fn planner_kernel() -> (Kernel, String) {
    let mut kernel = Kernel::new(config("spiffe://example.org/sanitaire/kernel", "0a")).unwrap();
    register(
        &mut kernel,
        &[
            (ALICE, NodeKind::Principal),
            (PLANNER, NodeKind::Agent),
            (CODER, NodeKind::Agent),
            (FEED, NodeKind::Feed),
        ],
    );
    let (token, _, _) = kernel
        .mint_delegation(
            &node(ALICE),
            &node(PLANNER),
            vec![grant("call_tool", "tool://repo/*")],
            &[],
            3_600_000,
            3,
        )
        .unwrap();
    (kernel, token)
}

#[test]
fn a_trusting_kernel_accepts_the_chain_with_its_exposure_and_its_limits() {
    let (mut planner, root) = planner_kernel();
    // The planner reads an untrusted page, then delegates: the hop says so.
    planner
        .record_edge(
            &node(FEED),
            &node(PLANNER),
            EdgeKind::Reads,
            Label {
                integrity: Integrity::Untrusted,
                ..bottom()
            },
        )
        .unwrap();
    let (handed, facts, _) = planner
        .delegate(&root, &node(CODER), &[grant("call_tool", READ)], None, None)
        .unwrap();
    assert!(facts.exposed);
    let planner_key = planner.info().unwrap().token_key;

    // partner.net's kernel trusts example.org's kernel for example.org only.
    let mut partner_config = config("spiffe://partner.net/sanitaire/kernel", "0b");
    partner_config.trusted_kernels = vec![planner_key.clone()];
    partner_config
        .trust_domains
        .insert("example.org".to_owned(), vec![planner_key]);
    let mut partner = Kernel::new(partner_config).unwrap();
    register(
        &mut partner,
        &[
            (CODER, NodeKind::Agent),
            (READ, NodeKind::Tool),
            (PUSH, NodeKind::Tool),
        ],
    );
    let (accepted, events) = partner.accept_delegation(&handed).unwrap();
    assert_eq!(accepted.chain, vec![node(PLANNER), node(CODER)]);
    // The planner was registered here as the delegator, and the coder is exposed by the chain.
    assert!(events.iter().any(|event| {
        serde_json::to_string(&event.body)
            .unwrap()
            .contains("node_registered")
    }));
    assert_eq!(partner.compartment(&node(CODER)).unwrap(), Seiqr::Exposed);
    // Its authority is what the planner handed on, nothing more.
    let read = partner
        .evaluate(&GateRequest {
            subject: node(CODER),
            action: GateAction::CallTool,
            resource: node(READ),
            arguments: BTreeMap::new(),
            recipient: None,
        })
        .unwrap();
    let push = partner
        .evaluate(&GateRequest {
            subject: node(CODER),
            action: GateAction::CallTool,
            resource: node(PUSH),
            arguments: BTreeMap::new(),
            recipient: None,
        })
        .unwrap();
    // Both tools default to high sensitivity, so the exposed coder is fenced from both; the push
    // is also outside its delegation.
    assert_eq!(read.verdict, Verdict::Deny);
    assert_eq!(push.verdict, Verdict::Deny);
    assert!(push.reasons.contains(&"outside-delegation".to_owned()));
    assert!(!read.reasons.contains(&"outside-delegation".to_owned()));

    // A kernel that does not trust example.org's key refuses the token.
    let mut stranger =
        Kernel::new(config("spiffe://elsewhere.net/sanitaire/kernel", "0c")).unwrap();
    register(&mut stranger, &[(CODER, NodeKind::Agent)]);
    assert!(stranger.accept_delegation(&handed).is_err());
}

#[test]
fn a_trust_domain_bound_to_other_keys_refuses_this_kernels_hops() {
    let (mut planner, root) = planner_kernel();
    let (handed, _, _) = planner
        .delegate(&root, &node(CODER), &[], None, None)
        .unwrap();
    let planner_key = planner.info().unwrap().token_key;
    let mut partner_config = config("spiffe://partner.net/sanitaire/kernel", "0b");
    partner_config.trusted_kernels = vec![planner_key];
    // example.org's hops must come from some other kernel.
    let other = Kernel::new(config("spiffe://example.org/other", "0d"))
        .unwrap()
        .info()
        .unwrap()
        .token_key;
    partner_config
        .trust_domains
        .insert("example.org".to_owned(), vec![other]);
    let mut partner = Kernel::new(partner_config).unwrap();
    register(&mut partner, &[(CODER, NodeKind::Agent)]);
    let error = partner.accept_delegation(&handed).unwrap_err().to_string();
    assert!(error.contains("not trusted"), "{error}");
}

#[test]
fn a_malformed_trust_domain_is_refused_at_construction() {
    let mut bad = config("spiffe://example.org/k", "0a");
    bad.trust_domains
        .insert("Example.org".to_owned(), Vec::new());
    assert!(Kernel::new(bad).is_err());
}

#[test]
fn resumed_kernels_bound_authority_exactly_as_the_original() {
    let (mut kernel, root) = planner_kernel();
    register(
        &mut kernel,
        &[
            ("spiffe://example.org/agent/helper", NodeKind::Agent),
            (READ, NodeKind::Tool),
            (PUSH, NodeKind::Tool),
        ],
    );
    let (to_coder, _, _) = kernel
        .delegate(&root, &node(CODER), &[grant("call_tool", READ)], None, None)
        .unwrap();
    kernel
        .delegate(
            &to_coder,
            &node("spiffe://example.org/agent/helper"),
            &[],
            None,
            None,
        )
        .unwrap();
    // A snapshot before the quarantine: resuming from it must replay the revocation.
    let snapshot = kernel.snapshot().unwrap();
    let snapshot_seq = kernel.log().len();
    // Quarantining the coder revokes its block, so the helper loses its authority too.
    kernel
        .contain(
            &node(CODER),
            sanitaire_schema::Rung::CredentialRevoke,
            "docker".to_owned(),
            sanitaire_schema::Outcome::Succeeded,
            None,
        )
        .unwrap();
    let expected = [
        call(&mut kernel, PLANNER, READ),
        call(&mut kernel, PLANNER, PUSH),
        call(&mut kernel, "spiffe://example.org/agent/helper", READ),
    ];
    assert_eq!(expected, [Verdict::Allow, Verdict::Allow, Verdict::Deny]);

    let log = kernel.log().to_vec();
    let config = config("spiffe://example.org/sanitaire/kernel", "0a");
    let mut replayed = Kernel::resume(config.clone(), log.clone()).unwrap();
    let (base, tail) = log.split_at(snapshot_seq);
    let mut restored = KernelBuilder::new(config)
        .resume_from_snapshot(snapshot, base.last().unwrap().clone(), tail.to_vec())
        .unwrap();
    for resumed in [&mut replayed, &mut restored] {
        assert_eq!(
            [
                call(resumed, PLANNER, READ),
                call(resumed, PLANNER, PUSH),
                call(resumed, "spiffe://example.org/agent/helper", READ),
            ],
            expected
        );
        // The revoked chain stays refused after a restart.
        assert!(resumed.verify_delegation(&to_coder).is_err());
    }
}

#[test]
fn an_expired_delegation_allows_nothing() {
    let mut kernel = Kernel::new(config("spiffe://example.org/sanitaire/kernel", "0a")).unwrap();
    register(
        &mut kernel,
        &[
            (ALICE, NodeKind::Principal),
            (PLANNER, NodeKind::Agent),
            (READ, NodeKind::Tool),
        ],
    );
    // Each clock reading advances 1 ms; the delegation lasts 3.
    let (token, _, _) = kernel
        .mint_delegation(
            &node(ALICE),
            &node(PLANNER),
            vec![grant("*", "*")],
            &[],
            3,
            0,
        )
        .unwrap();
    assert_eq!(call(&mut kernel, PLANNER, READ), Verdict::Allow);
    for _ in 0..3 {
        call(&mut kernel, PLANNER, READ);
    }
    assert_eq!(call(&mut kernel, PLANNER, READ), Verdict::Deny);
    assert!(kernel.verify_delegation(&token).is_err());
}
