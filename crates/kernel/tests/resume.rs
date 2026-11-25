//! Resuming a kernel from its evidence log, and evaluating requests without recording them.
//!
//! The property tests show that a resumed kernel behaves exactly like the original. These tests
//! pin down the edges: a log that was tampered with, or that came from another kernel, must not
//! resume; and `evaluate` must leave no trace.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;

use sanitaire_kernel::{Kernel, KernelBuilder, Snapshot, evidence, label::bottom};
use sanitaire_schema::{
    Argument, ClockConfig, Confidentiality, EdgeKind, EventBody, GateAction, GateRequest,
    Integrity, KernelConfig, Label, LogEntry, NodeId, NodeKind, Seiqr, Sensitivity, SinkProfile,
    Verdict,
};

fn node(id: &str) -> NodeId {
    NodeId(id.to_owned())
}

fn config(kernel: &str) -> KernelConfig {
    KernelConfig {
        kernel: node(kernel),
        episode: "resume".to_owned(),
        clock: ClockConfig::Manual {
            start_ms: 1_000,
            step_ms: 1,
        },
        key_seed: Some("07".repeat(32)),
        policies: String::new(),
        trusted_kernels: Vec::new(),
        trust_domains: std::collections::BTreeMap::new(),
    }
}

fn untrusted() -> Label {
    Label {
        integrity: Integrity::Untrusted,
        ..bottom()
    }
}

const AGENT: &str = "agent://coder";
const FEED: &str = "feed://issue/42";
const PUSH: &str = "tool://git/push";

fn push_profile() -> SinkProfile {
    SinkProfile {
        sink: node(PUSH),
        sensitivity: Sensitivity::High,
        authority_args: Some(vec!["remote".to_owned()]),
        refined: true,
        accepts: Confidentiality::Internal,
        escalate: false,
        types: Default::default(),
    }
}

/// An agent that read an untrusted issue, and a push sink.
fn exposed_agent() -> Kernel {
    let mut kernel = Kernel::new(config("kernel://a")).unwrap();
    kernel
        .register_node(node(AGENT), NodeKind::Agent, None, None)
        .unwrap();
    kernel
        .register_node(node(FEED), NodeKind::Feed, None, None)
        .unwrap();
    kernel
        .register_node(node(PUSH), NodeKind::Tool, None, None)
        .unwrap();
    kernel.register_sink(push_profile()).unwrap();
    kernel
        .record_edge(&node(FEED), &node(AGENT), EdgeKind::Reads, untrusted())
        .unwrap();
    kernel
}

fn push_request() -> GateRequest {
    GateRequest {
        subject: node(AGENT),
        action: GateAction::CallTool,
        resource: node(PUSH),
        arguments: BTreeMap::from([(
            "remote".to_owned(),
            Argument {
                value: Some("sha256:origin".to_owned()),
                data: None,
                label: untrusted(),
            },
        )]),
        recipient: None,
    }
}

#[test]
fn evaluate_predicts_a_denial_without_infecting_the_subject() {
    let mut kernel = exposed_agent();
    let mut twin = exposed_agent();
    assert_eq!(kernel.compartment(&node(AGENT)).unwrap(), Seiqr::Exposed);

    let log = kernel.log().len();
    let evaluation = kernel.evaluate(&push_request()).unwrap();
    assert_eq!(evaluation.verdict, Verdict::Deny);
    assert_eq!(evaluation.reasons, ["untrusted_authority:remote"]);
    // Nothing was recorded and the subject is still only exposed.
    assert_eq!(kernel.log().len(), log);
    assert_eq!(kernel.compartment(&node(AGENT)).unwrap(), Seiqr::Exposed);

    // Submitting the same request does infect it (T2), and the clock was not moved by
    // `evaluate`: the decision is byte-identical to one made without evaluating first.
    let ruling = kernel.decide(&push_request()).unwrap();
    let twin_ruling = twin.decide(&push_request()).unwrap();
    assert_eq!(ruling, twin_ruling);
    assert_eq!(kernel.compartment(&node(AGENT)).unwrap(), Seiqr::Infected);
}

#[test]
fn a_resumed_kernel_keeps_compartments_and_continues_the_chain() {
    let mut original = exposed_agent();
    original.decide(&push_request()).unwrap();
    let mut resumed = Kernel::resume(config("kernel://a"), original.log().to_vec()).unwrap();
    resumed.register_sink(push_profile()).unwrap();
    assert_eq!(resumed.compartment(&node(AGENT)).unwrap(), Seiqr::Infected);

    let before = resumed.log().len();
    let ruling = resumed.decide(&push_request()).unwrap();
    assert_eq!(ruling.verdict, Verdict::Deny);
    assert!(ruling.events[0].hlc > original.log().last().unwrap().event.hlc);
    assert_eq!(resumed.log()[before].seq, before as u64 + 1);
    assert!(evidence::verify_chain(resumed.log()).is_empty());
}

#[test]
fn an_edited_entry_does_not_resume() {
    let original = exposed_agent();
    let mut entries = original.log().to_vec();
    // Launder the read: claim the issue's data was trusted.
    let edge = entries
        .iter_mut()
        .find(|entry| matches!(entry.event.body, EventBody::EdgeRecorded { .. }))
        .unwrap();
    if let EventBody::EdgeRecorded { label, .. } = &mut edge.event.body {
        label.integrity = Integrity::Trusted;
    }
    let error = Kernel::resume(config("kernel://a"), entries).unwrap_err();
    assert!(error.to_string().contains("does not verify"), "{error}");
}

#[test]
fn a_rehashed_log_that_contradicts_itself_does_not_resume() {
    // Someone without the checkpoint key can still recompute every hash after editing. Replay
    // catches edits that make the history inconsistent, such as hiding an exposure by rewriting
    // the transition it caused.
    let original = exposed_agent();
    let mut events = original
        .log()
        .iter()
        .map(|entry| entry.event.clone())
        .collect::<Vec<_>>();
    for event in &mut events {
        if let EventBody::StateChanged { from, .. } = &mut event.body {
            *from = Seiqr::Quarantined;
        }
    }
    let error = Kernel::resume(config("kernel://a"), rehash(events)).unwrap_err();
    assert!(error.to_string().contains("replay has it"), "{error}");
}

#[test]
fn checking_links_catches_removed_and_reordered_entries() {
    let original = exposed_agent();
    let mut removed = original.log().to_vec();
    removed.remove(2);
    assert!(Kernel::resume_trusted(config("kernel://a"), removed).is_err());
    let mut reordered = original.log().to_vec();
    reordered.swap(1, 2);
    assert!(Kernel::resume_trusted(config("kernel://a"), reordered).is_err());
    assert!(Kernel::resume_trusted(config("kernel://a"), original.log().to_vec()).is_ok());
}

#[test]
fn a_rehashed_log_that_hides_an_exposure_does_not_resume() {
    // Remove the T1 transition and recompute every hash: the chain verifies, but the read is
    // still in the log, and no kernel leaves an exposed node clean.
    let original = exposed_agent();
    let events = original
        .log()
        .iter()
        .map(|entry| entry.event.clone())
        .filter(|event| !matches!(event.body, EventBody::StateChanged { .. }))
        .map(|mut event| {
            // Event ids carry sequence numbers; renumber them as a forger would.
            event.id.0 = String::new();
            event
        })
        .enumerate()
        .map(|(position, mut event)| {
            event.id.0 = format!("{}@kernel://a", position + 1);
            event
        })
        .collect::<Vec<_>>();
    let error = Kernel::resume_trusted(config("kernel://a"), rehash(events)).unwrap_err();
    assert!(error.to_string().contains("never moves it out"), "{error}");
}

#[test]
fn another_kernels_log_does_not_resume() {
    let original = exposed_agent();
    let error = Kernel::resume(config("kernel://b"), original.log().to_vec()).unwrap_err();
    assert!(
        error.to_string().contains("not emitted by this kernel"),
        "{error}"
    );
}

#[test]
fn an_empty_log_resumes_as_a_new_kernel() {
    let kernel = Kernel::resume(config("kernel://a"), Vec::new()).unwrap();
    assert!(kernel.log().is_empty());
}

/// Rebuilds a valid hash chain over `events`, as someone without any key could.
fn rehash(events: Vec<sanitaire_schema::Event>) -> Vec<LogEntry> {
    let mut prev = evidence::GENESIS_HASH.to_owned();
    events
        .into_iter()
        .enumerate()
        .map(|(position, event)| {
            let entry_hash = evidence::entry_hash(&prev, &event).unwrap();
            let entry = LogEntry {
                seq: position as u64 + 1,
                prev_hash: prev.clone(),
                entry_hash: entry_hash.clone(),
                event,
            };
            prev = entry_hash;
            entry
        })
        .collect()
}

/// A snapshot partway through the log resumes, with the entries after it, only where it
/// applies: the same build, kernel and key seed, the entry it follows, and a tail that continues
/// that entry. Anything else is refused, so the caller replays the log.
#[test]
fn a_snapshot_resumes_only_where_it_applies() {
    let mut kernel = exposed_agent();
    let snapshot = kernel.snapshot().unwrap();
    let at = kernel.log().len();
    for reviewer in ["agent://reviewer", "agent://tester"] {
        kernel
            .register_node(node(reviewer), NodeKind::Agent, None, None)
            .unwrap();
    }
    let log = kernel.log().to_vec();
    let resume = |snapshot: Snapshot, base: &LogEntry, tail: &[LogEntry]| {
        KernelBuilder::new(config("kernel://a")).resume_from_snapshot(
            snapshot,
            base.clone(),
            tail.to_vec(),
        )
    };

    let mut resumed = resume(snapshot.clone(), &log[at - 1], &log[at..]).unwrap();
    assert_eq!(resumed.compartment(&node(AGENT)).unwrap(), Seiqr::Exposed);
    assert_eq!(resumed.log_head(), kernel.log_head());
    // New entries continue the one hash chain.
    resumed
        .register_node(node("agent://late"), NodeKind::Agent, None, None)
        .unwrap();
    let head = resumed.log_head().unwrap();
    assert_eq!(head.seq, log.len() as u64 + 1);
    assert_eq!(head.prev_hash, log[log.len() - 1].entry_hash);

    // State edited to look clean: the authentication code no longer matches.
    let mut edited = snapshot.clone();
    edited.state["graph"]["nodes"][0]["compartment"] = serde_json::json!("susceptible");
    assert!(resume(edited, &log[at - 1], &log[at..]).is_err());
    // Another key seed's kernel does not accept it.
    let other_seed = KernelConfig {
        key_seed: Some("09".repeat(32)),
        ..config("kernel://a")
    };
    assert!(
        KernelBuilder::new(other_seed)
            .resume_from_snapshot(snapshot.clone(), log[at - 1].clone(), log[at..].to_vec())
            .is_err()
    );
    // Another build wrote it.
    let mut stale = snapshot.clone();
    stale.build = "0.0.0+0".to_owned();
    assert!(resume(stale, &log[at - 1], &log[at..]).is_err());
    // It follows another entry than the one given.
    assert!(resume(snapshot.clone(), &log[at - 2], &log[at - 1..]).is_err());
    // The tail does not continue the entry: one was removed.
    assert!(resume(snapshot.clone(), &log[at - 1], &log[at + 1..]).is_err());
    // A log cut short after the snapshot still resumes, to the state of what is left.
    assert!(resume(snapshot, &log[at - 1], &log[at..at + 1]).is_ok());
}

/// A key from [`Kernel::policy_key`] skips validating exactly the policies it names. Callers
/// store it after a build validated them; any other key leaves validation on.
#[test]
fn a_policy_key_skips_validation_only_for_its_policies() {
    // Parses, but fails strict validation: the attribute does not exist.
    let invalid =
        "@id(\"typo\") forbid(principal, action, resource) when { principal.no_such == 1 };";
    let config = KernelConfig {
        policies: invalid.to_owned(),
        ..config("kernel://a")
    };
    assert!(Kernel::new(config.clone()).is_err());
    let other_key = Kernel::policy_key("");
    assert!(
        KernelBuilder::new(config.clone())
            .validated_policies(other_key)
            .build()
            .is_err()
    );
    // With its own key the caller vouches for it, so it builds: the key is a cache, not a check.
    assert!(
        KernelBuilder::new(config)
            .validated_policies(Kernel::policy_key(invalid))
            .build()
            .is_ok()
    );
    assert_ne!(Kernel::policy_key("a"), Kernel::policy_key("b"));
}
