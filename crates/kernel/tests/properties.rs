//! Property tests for the kernel's invariants (§11).
//!
//! - Exposure computed incrementally, with edges inserted in any order, equals a single pass in
//!   time order and equals a two-rule Datalog program that restates §5.2 directly.
//! - Exposure is monotone within an epoch (INV-6).
//! - Over random sequences of operations: the fence holds (INV-1), every allowed high-sensitivity
//!   action was sound (INV-2), only the transitions of §4.2 occur, failed operations change
//!   nothing, the evidence log verifies, and replaying the operations reproduces the log exactly.
//!
//! Set `PROPTEST_CASES` to raise the number of cases (`just proptest-deep` runs a million).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};

use proptest::prelude::*;
use sanitaire_kernel::{
    Kernel, KernelBuilder, evidence,
    graph::{Graph, can_be_exposed, carries_exposure},
    label::{bottom, flows_to, join},
};
use sanitaire_schema::{
    Argument, ClockConfig, Confidentiality, EdgeKind, Endorsement, EventBody, EventId, GateAction,
    GateRequest, Hlc, Integrity, KernelConfig, Label, NodeId, NodeKind, Outcome, Rung, Seiqr,
    Sensitivity, SinkProfile, ValueType, Verdict,
};

#[allow(clippy::all, missing_docs, unreachable_pub)]
mod oracle {
    use ascent::{ascent, lattice::Dual};

    ascent! {
        /// §5.2 as Datalog. An edge carries exposure into `to`'s epoch at time `t` if its data was
        /// untrusted when it left `from`, or if `from` was exposed strictly before `t` in the
        /// epoch containing `t`.
        pub struct Exposure;
        relation carrier(u32, u32, u64, bool);
        relation epoch_of(u32, u64, usize);
        lattice exposed(u32, usize, Dual<u64>);

        exposed(to, epoch, Dual(*t)) <--
            carrier(_from, to, t, untrusted), if *untrusted, epoch_of(to, t, epoch);
        exposed(to, to_epoch, Dual(*t)) <--
            carrier(from, to, t, _), epoch_of(from, t, from_epoch),
            exposed(from, from_epoch, ?Dual(since)), if since < t,
            epoch_of(to, t, to_epoch);
    }
}

fn at(wall_ms: u64) -> Hlc {
    Hlc {
        wall_ms,
        logical: 0,
        node: "k".to_owned(),
    }
}

// ----- Exposure --------------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct Scenario {
    kinds: Vec<NodeKind>,
    epochs: Vec<BTreeSet<u64>>,
    edges: Vec<(usize, usize, EdgeKind, bool, u64)>,
    order: Vec<usize>,
}

fn scenario() -> impl Strategy<Value = Scenario> {
    let kind = prop::sample::select(vec![
        NodeKind::Feed,
        NodeKind::Agent,
        NodeKind::Agent,
        NodeKind::Agent,
        NodeKind::Memory,
        NodeKind::Tool,
        NodeKind::Principal,
        NodeKind::Credential,
    ]);
    let edge_kind = prop::sample::select(vec![
        EdgeKind::Delegates,
        EdgeKind::Reads,
        EdgeKind::Writes,
        EdgeKind::Invokes,
        EdgeKind::Derives,
        EdgeKind::Publishes,
    ]);
    (2usize..10)
        .prop_flat_map(move |nodes| {
            (
                prop::collection::vec(kind.clone(), nodes),
                prop::collection::vec(prop::collection::btree_set(1u64..30, 0..3), nodes),
                prop::collection::vec(
                    (
                        0..nodes,
                        0..nodes,
                        edge_kind.clone(),
                        prop::bool::weighted(0.15),
                        0u64..30,
                    ),
                    0..40,
                ),
            )
        })
        .prop_flat_map(|(kinds, epochs, edges)| {
            let order = Just((0..edges.len()).collect::<Vec<_>>()).prop_shuffle();
            (Just(kinds), Just(epochs), Just(edges), order)
        })
        .prop_map(|(kinds, epochs, edges, order)| Scenario {
            kinds,
            epochs,
            edges,
            order,
        })
}

fn build(scenario: &Scenario) -> Graph {
    let mut graph = Graph::new();
    for (i, kind) in scenario.kinds.iter().enumerate() {
        graph
            .add_node(NodeId(format!("n{i}")), *kind, None, None)
            .unwrap();
    }
    for (i, starts) in scenario.epochs.iter().enumerate() {
        for start in starts {
            graph
                .start_epoch(u32::try_from(i).unwrap(), at(*start))
                .unwrap();
        }
    }
    for &position in &scenario.order {
        let (from, to, kind, untrusted, t) = scenario.edges[position];
        graph.insert_edge(
            u32::try_from(from).unwrap(),
            u32::try_from(to).unwrap(),
            kind,
            untrusted,
            at(t),
            EventId(format!("e{position}")),
        );
    }
    graph
}

fn datalog(scenario: &Scenario) -> Vec<(u32, usize, u64)> {
    let epoch_at = |node: usize, t: u64| {
        scenario.epochs[node]
            .iter()
            .filter(|start| **start < t)
            .count()
    };
    let mut program = oracle::Exposure::default();
    for &(from, to, kind, untrusted, t) in &scenario.edges {
        if !carries_exposure(kind) || !can_be_exposed(scenario.kinds[to]) {
            continue;
        }
        let (from32, to32) = (u32::try_from(from).unwrap(), u32::try_from(to).unwrap());
        let untrusted = untrusted || scenario.kinds[from] == NodeKind::Feed;
        program.carrier.push((from32, to32, t, untrusted));
        program.epoch_of.push((from32, t, epoch_at(from, t)));
        program.epoch_of.push((to32, t, epoch_at(to, t)));
    }
    program.run();
    let mut exposed = program
        .exposed
        .into_iter()
        .map(|(node, epoch, since)| (node, epoch, since.0))
        .collect::<Vec<_>>();
    exposed.sort_unstable();
    exposed
}

fn summary(graph: &Graph) -> Vec<(u32, usize, u64)> {
    graph
        .exposure_by_epoch()
        .into_iter()
        .map(|(node, epoch, since)| (node, epoch, since.wall_ms))
        .collect()
}

proptest! {
    #[test]
    fn incremental_exposure_matches_a_single_pass_and_datalog(scenario in scenario()) {
        let mut graph = build(&scenario);
        let incremental = summary(&graph);
        graph.recompute();
        prop_assert_eq!(&incremental, &summary(&graph));
        prop_assert_eq!(&incremental, &datalog(&scenario));
    }

    #[test]
    fn exposure_is_monotone_within_an_epoch(mut scenario in scenario()) {
        for starts in &mut scenario.epochs {
            starts.clear();
        }
        let mut order = (0..scenario.edges.len()).collect::<Vec<_>>();
        order.sort_by_key(|&position| scenario.edges[position].4);
        let mut graph = build(&Scenario { order: Vec::new(), ..scenario.clone() });
        let mut before: BTreeMap<u32, u64> = BTreeMap::new();
        for position in order {
            let (from, to, kind, untrusted, t) = scenario.edges[position];
            graph.insert_edge(
                u32::try_from(from).unwrap(),
                u32::try_from(to).unwrap(),
                kind,
                untrusted,
                at(t),
                EventId(String::new()),
            );
            let now: BTreeMap<u32, u64> = summary(&graph)
                .into_iter()
                .map(|(node, _, since)| (node, since))
                .collect();
            for (node, since) in &before {
                prop_assert_eq!(now.get(node), Some(since));
            }
            before = now;
        }
    }
}

proptest! {
    /// With feeds as the only source of untrusted data, the forensic trace from the feeds and the
    /// maintained exposure must name the same nodes at the same times.
    #[test]
    fn tracing_from_feeds_matches_exposure(mut scenario in scenario()) {
        for starts in &mut scenario.epochs {
            starts.clear();
        }
        for edge in &mut scenario.edges {
            edge.3 = false;
            edge.4 += 1; // every flow strictly after the feeds' start time
        }
        let graph = build(&scenario);
        let feeds = scenario
            .kinds
            .iter()
            .enumerate()
            .filter(|(_, kind)| **kind == NodeKind::Feed)
            .map(|(ix, _)| (u32::try_from(ix).unwrap(), at(0)))
            .collect::<Vec<_>>();
        let traced: Vec<(u32, u64)> = graph
            .reachable_from(&feeds)
            .into_iter()
            .filter(|(ix, _)| scenario.kinds[*ix as usize] != NodeKind::Feed)
            .map(|(ix, since)| (ix, since.wall_ms))
            .collect();
        let exposed: Vec<(u32, u64)> = summary(&graph)
            .into_iter()
            .map(|(ix, _, since)| (ix, since))
            .collect();
        prop_assert_eq!(traced, exposed);
    }
}

// ----- Labels ----------------------------------------------------------------------------------

fn endorsement(id: &str) -> Endorsement {
    Endorsement {
        id: id.to_owned(),
        sink: "tool://s".to_owned(),
        validator: "v".to_owned(),
        fields: vec!["f".to_owned()],
        expires: at(100),
    }
}

fn label() -> impl Strategy<Value = Label> {
    (
        any::<bool>(),
        0u8..3,
        prop::collection::btree_set(prop::sample::select(vec!["a", "b", "c", "d"]), 0..4),
        prop::collection::btree_set(prop::sample::select(vec!["e1", "e2", "e3"]), 0..3),
    )
        .prop_map(|(untrusted, level, origins, endorsements)| Label {
            integrity: if untrusted {
                Integrity::Untrusted
            } else {
                Integrity::Trusted
            },
            confidentiality: [
                Confidentiality::Public,
                Confidentiality::Internal,
                Confidentiality::Secret,
            ][usize::from(level)],
            origins: origins.into_iter().map(|o| NodeId(o.to_owned())).collect(),
            endorsements: endorsements.into_iter().map(endorsement).collect(),
        })
}

fn same_endorsements(a: &Label, b: &Label) -> bool {
    let ids = |label: &Label| {
        label
            .endorsements
            .iter()
            .map(|e| e.id.clone())
            .collect::<BTreeSet<_>>()
    };
    ids(a) == ids(b)
}

proptest! {
    #[test]
    fn join_is_a_semilattice(a in label(), b in label(), c in label()) {
        let ab = join(&a, &b);
        let ba = join(&b, &a);
        prop_assert!(flows_to(&ab, &ba) && flows_to(&ba, &ab));
        prop_assert!(same_endorsements(&ab, &ba));
        let left = join(&join(&a, &b), &c);
        let right = join(&a, &join(&b, &c));
        prop_assert!(flows_to(&left, &right) && flows_to(&right, &left));
        prop_assert!(same_endorsements(&left, &right));
        prop_assert!(flows_to(&a, &ab) && flows_to(&b, &ab));
        let aa = join(&a, &a);
        prop_assert!(flows_to(&aa, &a) && flows_to(&a, &aa));
        prop_assert!(flows_to(&bottom(), &a));
    }

    #[test]
    fn joining_never_gains_an_endorsement(a in label(), b in label()) {
        let joined = join(&a, &b);
        for endorsement in &joined.endorsements {
            prop_assert!(a.endorsements.contains(endorsement) || b.endorsements.contains(endorsement));
            if a.integrity == Integrity::Untrusted {
                prop_assert!(a.endorsements.contains(endorsement));
            }
            if b.integrity == Integrity::Untrusted {
                prop_assert!(b.endorsements.contains(endorsement));
            }
        }
    }
}

// ----- The kernel under random operations --------------------------------------------------------

const PRINCIPAL: &str = "principal://owner";
const FEED: &str = "feed://issues/1";
const MEMORY: &str = "memory://notes";
const AGENTS: [&str; 4] = ["agent://a0", "agent://a1", "agent://a2", "agent://a3"];
const LOW_TOOL: &str = "tool://search";
const REFINED_TOOL: &str = "tool://deploy";
const COARSE_TOOL: &str = "tool://publish";
const GRANT: &str = "grant://ci";
const HIGH_CREDENTIAL: &str = "credential://deploy-key";
const LOW_CREDENTIAL: &str = "credential://read-token";
const ENDORSED_VALUE: &str = "sha256:endorsed";

fn node(id: &str) -> NodeId {
    NodeId(id.to_owned())
}

#[derive(Debug, Clone)]
enum Op {
    Edge {
        from: usize,
        to: usize,
        kind: EdgeKind,
        untrusted: bool,
    },
    Decide {
        subject: usize,
        sink: usize,
        recipient: usize,
        untrusted: bool,
        endorsed: bool,
        /// How the argument travels: 0, its reference only; 1, a value of the refined sink's
        /// declared type; 2, a value outside it.
        data: u8,
    },
    Endorse,
    Contain {
        target: usize,
        rung: Rung,
        outcome: Outcome,
    },
    Release {
        target: usize,
    },
}

fn op() -> impl Strategy<Value = Op> {
    let rung = prop::sample::select(vec![
        Rung::Downgrade,
        Rung::EgressDeny,
        Rung::CredentialRevoke,
        Rung::SandboxFreeze,
        Rung::Kill,
    ]);
    let outcome = prop::sample::select(vec![Outcome::Succeeded, Outcome::Failed, Outcome::Pending]);
    let kind = prop::sample::select(vec![EdgeKind::Delegates, EdgeKind::Reads, EdgeKind::Writes]);
    prop_oneof![
        4 => (0usize..7, 0usize..5, kind, prop::bool::weighted(0.2))
            .prop_map(|(from, to, kind, untrusted)| Op::Edge { from, to, kind, untrusted }),
        5 => (0usize..4, 0usize..6, 0usize..4, any::<bool>(), any::<bool>(), 0u8..3).prop_map(
            |(subject, sink, recipient, untrusted, endorsed, data)| Op::Decide { subject, sink, recipient, untrusted, endorsed, data }
        ),
        1 => Just(Op::Endorse),
        1 => (0usize..4, rung, outcome).prop_map(|(target, rung, outcome)| Op::Contain { target, rung, outcome }),
        1 => (0usize..4).prop_map(|target| Op::Release { target }),
    ]
}

fn config() -> KernelConfig {
    KernelConfig {
        kernel: node("kernel://test"),
        episode: "prop".to_owned(),
        clock: ClockConfig::Manual {
            start_ms: 1_000,
            step_ms: 1,
        },
        key_seed: Some("42".repeat(32)),
        policies: String::new(),
        trusted_kernels: Vec::new(),
        trust_domains: std::collections::BTreeMap::new(),
    }
}

const SINKS: [(&str, Sensitivity, bool); 3] = [
    (LOW_TOOL, Sensitivity::Low, false),
    (REFINED_TOOL, Sensitivity::High, true),
    (COARSE_TOOL, Sensitivity::High, false),
];

/// Sink profiles are configuration, not events: a resumed kernel registers them again.
fn register_sinks(kernel: &mut Kernel) {
    for (tool, sensitivity, refined) in SINKS {
        kernel
            .register_sink(SinkProfile {
                sink: node(tool),
                sensitivity,
                authority_args: Some(vec!["target".to_owned()]),
                refined,
                accepts: Confidentiality::Internal,
                escalate: false,
                // The refined sink declares a type for its target (§5.3).
                types: if refined {
                    BTreeMap::from([(
                        "target".to_owned(),
                        ValueType::OneOf {
                            values: vec![serde_json::json!("eu"), serde_json::json!("us")],
                        },
                    )])
                } else {
                    BTreeMap::new()
                },
            })
            .unwrap();
    }
}

fn setup() -> Kernel {
    let mut kernel = Kernel::new(config()).unwrap();
    let register =
        |kernel: &mut Kernel, id: &str, kind: NodeKind, sensitivity: Option<Sensitivity>| {
            kernel
                .register_node(node(id), kind, sensitivity, None)
                .unwrap();
        };
    register(&mut kernel, PRINCIPAL, NodeKind::Principal, None);
    register(&mut kernel, FEED, NodeKind::Feed, None);
    register(&mut kernel, MEMORY, NodeKind::Memory, None);
    for agent in AGENTS {
        register(&mut kernel, agent, NodeKind::Agent, None);
    }
    for (tool, _, _) in SINKS {
        register(&mut kernel, tool, NodeKind::Tool, None);
    }
    register_sinks(&mut kernel);
    register(&mut kernel, GRANT, NodeKind::Grant, Some(Sensitivity::High));
    register(
        &mut kernel,
        HIGH_CREDENTIAL,
        NodeKind::Credential,
        Some(Sensitivity::High),
    );
    register(
        &mut kernel,
        LOW_CREDENTIAL,
        NodeKind::Credential,
        Some(Sensitivity::Low),
    );
    kernel
        .record_edge(
            &node(GRANT),
            &node(HIGH_CREDENTIAL),
            EdgeKind::Derives,
            bottom(),
        )
        .unwrap();
    kernel
}

/// Sources an edge may come from, then the destinations (exposable nodes).
fn edge_endpoint(index: usize) -> &'static str {
    [
        FEED, PRINCIPAL, MEMORY, AGENTS[0], AGENTS[1], AGENTS[2], AGENTS[3],
    ][index]
}

fn sink(index: usize) -> (GateAction, &'static str) {
    [
        (GateAction::CallTool, LOW_TOOL),
        (GateAction::CallTool, REFINED_TOOL),
        (GateAction::CallTool, COARSE_TOOL),
        (GateAction::RequestCredential, HIGH_CREDENTIAL),
        (GateAction::RequestCredential, LOW_CREDENTIAL),
        (GateAction::MintCredential, HIGH_CREDENTIAL),
    ][index]
}

fn allowed_transition(from: Seiqr, to: Seiqr) -> bool {
    use Seiqr::{Exposed, Infected, Quarantined, Recovered, Susceptible};
    matches!(
        (from, to),
        (Susceptible | Recovered, Exposed)
            | (Exposed, Infected)
            | (Susceptible | Exposed | Infected, Quarantined)
            | (Quarantined, Recovered)
    )
}

fn high(id: &NodeId) -> bool {
    id.0 == HIGH_CREDENTIAL || id.0 == GRANT
}

/// Applies one operation and checks every per-step invariant.
fn apply(kernel: &mut Kernel, op: &Op) -> Result<(), TestCaseError> {
    let log_before = kernel.log().len();
    let result = match op {
        Op::Edge {
            from,
            to,
            kind,
            untrusted,
        } => {
            let label = Label {
                integrity: if *untrusted {
                    Integrity::Untrusted
                } else {
                    Integrity::Trusted
                },
                ..bottom()
            };
            kernel.record_edge(
                &node(edge_endpoint(*from)),
                &node(edge_endpoint(to + 2)),
                *kind,
                label,
            )
        }
        Op::Decide {
            subject,
            sink: index,
            recipient,
            untrusted,
            endorsed,
            data,
        } => {
            let (action, resource) = sink(*index);
            let subject_node = node(AGENTS[*subject]);
            let compartment = kernel.compartment(&subject_node).unwrap();
            let label = if *untrusted {
                Label {
                    integrity: Integrity::Untrusted,
                    endorsements: if *endorsed {
                        vec![endorsement_for_deploy()]
                    } else {
                        Vec::new()
                    },
                    ..bottom()
                }
            } else {
                bottom()
            };
            let request = GateRequest {
                subject: subject_node,
                action,
                resource: node(resource),
                arguments: BTreeMap::from([(
                    "target".to_owned(),
                    // With its value, the kernel derives the reference itself, so the recorded
                    // endorsement (bound to ENDORSED_VALUE) does not cover it; its type may.
                    match data {
                        0 => Argument {
                            value: Some(ENDORSED_VALUE.to_owned()),
                            data: None,
                            label,
                        },
                        1 => Argument {
                            value: None,
                            data: Some(serde_json::json!("eu")),
                            label,
                        },
                        _ => Argument {
                            value: None,
                            data: Some(serde_json::json!("attacker")),
                            label,
                        },
                    },
                )]),
                recipient: Some(node(AGENTS[*recipient])),
            };
            // `evaluate` predicts `decide` exactly, and records nothing.
            let predicted = kernel.evaluate(&request);
            prop_assert_eq!(kernel.log().len(), log_before);
            let ruling = kernel.decide(&request);
            match (&predicted, &ruling) {
                (Ok(predicted), Ok(ruling)) => {
                    prop_assert_eq!(predicted.verdict, ruling.verdict);
                    prop_assert_eq!(&predicted.policy, &ruling.policy);
                    prop_assert_eq!(&predicted.reasons, &ruling.reasons);
                }
                (Err(_), Err(_)) => {}
                _ => prop_assert!(false, "evaluate and decide disagree about failing"),
            }
            if let Ok(ruling) = &ruling {
                let high_sink = matches!(*index, 1 | 2 | 3 | 5);
                if ruling.verdict == Verdict::Allow && high_sink {
                    // INV-2: the subject was not infected or quarantined, and the authority-bearing
                    // argument was trusted, carried a recorded endorsement for this sink, or was a
                    // value of the type this sink declares.
                    prop_assert!(!matches!(compartment, Seiqr::Infected | Seiqr::Quarantined));
                    prop_assert!(
                        !*untrusted
                            || (resource == REFINED_TOOL
                                && ((*endorsed && *data == 0) || *data == 1))
                    );
                }
            }
            ruling.map(|ruling| ruling.events)
        }
        Op::Endorse => kernel.endorse(
            ENDORSED_VALUE.to_owned(),
            endorsement_for_deploy(),
            Some(node(PRINCIPAL)),
        ),
        Op::Contain {
            target,
            rung,
            outcome,
        } => kernel.contain(
            &node(AGENTS[*target]),
            *rung,
            "test".to_owned(),
            *outcome,
            None,
        ),
        Op::Release { target } => {
            kernel.release(&node(AGENTS[*target]), vec!["checked".to_owned()], None)
        }
    };
    match result {
        // A failed operation changes nothing.
        Err(_) => prop_assert_eq!(kernel.log().len(), log_before),
        Ok(events) => {
            for event in &events {
                if let EventBody::StateChanged { from, to, .. } = &event.body {
                    prop_assert!(allowed_transition(*from, *to), "{from:?} -> {to:?}");
                }
            }
        }
    }
    // INV-1: no exposed, infected or quarantined node holds a live high-sensitivity credential.
    for (holder, credentials) in kernel.holdings() {
        let compartment = kernel.compartment(holder).unwrap();
        if matches!(
            compartment,
            Seiqr::Exposed | Seiqr::Infected | Seiqr::Quarantined
        ) {
            for credential in credentials.iter().filter(|credential| high(credential)) {
                prop_assert!(
                    kernel.revoked().contains(credential),
                    "{holder:?} holds {credential:?}"
                );
            }
        }
    }
    Ok(())
}

fn endorsement_for_deploy() -> Endorsement {
    Endorsement {
        id: "endorse-deploy-target".to_owned(),
        sink: REFINED_TOOL.to_owned(),
        validator: "allowlist".to_owned(),
        fields: vec!["target".to_owned()],
        expires: at(u64::MAX / 2),
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 128, ..ProptestConfig::default() })]

    #[test]
    fn invariants_hold_under_random_operations(ops in prop::collection::vec(op(), 1..40)) {
        let mut kernel = setup();
        for op in &ops {
            apply(&mut kernel, op)?;
        }
        prop_assert!(evidence::verify_chain(kernel.log()).is_empty());
        let checkpoint = kernel.checkpoint().unwrap();
        prop_assert!(kernel.verify_log(kernel.log(), Some(&checkpoint), None).unwrap().is_empty());

        // Determinism: the same operations from the same configuration give the same log.
        let mut replay = setup();
        for op in &ops {
            apply(&mut replay, op)?;
        }
        let hashes = |kernel: &Kernel| kernel.log().iter().map(|entry| entry.entry_hash.clone()).collect::<Vec<_>>();
        prop_assert_eq!(hashes(&kernel), hashes(&replay));
    }
}

/// The externally visible security state: every node's compartment, the exposed set, held
/// credentials and requested revocations.
type Observable = (
    Vec<(NodeId, Seiqr)>,
    Vec<NodeId>,
    BTreeMap<NodeId, BTreeSet<NodeId>>,
    BTreeSet<NodeId>,
);

fn observable(kernel: &Kernel) -> Observable {
    (
        kernel
            .graph()
            .nodes()
            .map(|(_, node)| (node.id.clone(), node.compartment))
            .collect(),
        kernel
            .exposure()
            .into_iter()
            .map(|exposed| exposed.node)
            .collect(),
        kernel.holdings().clone(),
        kernel.revoked().clone(),
    )
}

/// Event bodies logged since entry `after`, as JSON. Bodies carry no timestamps, so two kernels
/// that agree on every effect produce identical bodies even if their clocks differ.
fn bodies_since(kernel: &Kernel, after: usize) -> Vec<String> {
    kernel.log()[after..]
        .iter()
        .map(|entry| serde_json::to_string(&entry.event.body).unwrap())
        .collect()
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 128, ..ProptestConfig::default() })]

    /// A kernel rebuilt from another kernel's log is indistinguishable from it: same state, and the
    /// same effects for every later operation, with one hash chain across the restart.
    #[test]
    fn a_resumed_kernel_carries_on_exactly_where_the_original_stopped(
        before in prop::collection::vec(op(), 0..30),
        after in prop::collection::vec(op(), 1..20),
    ) {
        let mut original = setup();
        for op in &before {
            apply(&mut original, op)?;
        }
        let prefix = original.log().len();
        let mut resumed = Kernel::resume(config(), original.log().to_vec()).unwrap();
        register_sinks(&mut resumed);
        prop_assert_eq!(observable(&original), observable(&resumed));
        // On an intact log, checking only the links resumes the same state.
        let trusted = Kernel::resume_trusted(config(), original.log().to_vec()).unwrap();
        prop_assert_eq!(observable(&original), observable(&trusted));
        for op in &after {
            let (a, b) = (original.log().len(), resumed.log().len());
            prop_assert_eq!(a, b);
            apply(&mut original, op)?;
            apply(&mut resumed, op)?;
            prop_assert_eq!(bodies_since(&original, a), bodies_since(&resumed, b));
        }
        prop_assert_eq!(observable(&original), observable(&resumed));
        prop_assert!(evidence::verify_chain(resumed.log()).is_empty());
        // The resumed kernel kept the original history as it was.
        prop_assert_eq!(&resumed.log()[..prefix], &original.log()[..prefix]);
    }

    /// A kernel resumed from a snapshot taken partway through another kernel's log, plus the
    /// entries after it, is the kernel a full replay rebuilds: the same state, the same effects
    /// for every later operation, and one hash chain.
    #[test]
    fn a_kernel_resumed_from_a_snapshot_is_the_one_a_full_replay_rebuilds(
        before in prop::collection::vec(op(), 0..30),
        cut in 0_usize..30,
        after in prop::collection::vec(op(), 1..20),
    ) {
        let mut original = setup();
        let cut = cut % (before.len() + 1);
        let mut taken = None;
        for (index, op) in before.iter().enumerate() {
            if index == cut {
                taken = Some((original.snapshot().unwrap(), original.log().len()));
            }
            apply(&mut original, op)?;
        }
        let (snapshot, at) =
            taken.unwrap_or_else(|| (original.snapshot().unwrap(), original.log().len()));
        let log = original.log().to_vec();
        let mut resumed = KernelBuilder::new(config())
            .resume_from_snapshot(snapshot, log[at - 1].clone(), log[at..].to_vec())
            .unwrap();
        register_sinks(&mut resumed);
        prop_assert_eq!(observable(&original), observable(&resumed));
        prop_assert_eq!(
            original.snapshot().unwrap().state_json().unwrap(),
            resumed.snapshot().unwrap().state_json().unwrap()
        );
        for op in &after {
            let (a, b) = (original.log().len(), resumed.log().len());
            apply(&mut original, op)?;
            apply(&mut resumed, op)?;
            prop_assert_eq!(bodies_since(&original, a), bodies_since(&resumed, b));
        }
        prop_assert_eq!(observable(&original), observable(&resumed));
        // Timestamps differ (each clock runs on its own), so compare positions, not entries.
        prop_assert_eq!(
            original.log_head().map(|head| head.seq),
            resumed.log_head().map(|head| head.seq)
        );
    }
}

/// Non-vacuity, as with the TLA+ witnesses: random operations must actually reach the states the
/// invariants talk about, or the properties above could pass without testing anything.
#[test]
fn random_operations_reach_every_interesting_state() {
    use proptest::{strategy::ValueTree, test_runner::TestRunner};

    let mut runner = TestRunner::deterministic();
    let mut seen = BTreeSet::new();
    for _ in 0..400 {
        let ops = prop::collection::vec(op(), 1..40)
            .new_tree(&mut runner)
            .unwrap()
            .current();
        let mut kernel = setup();
        for op in &ops {
            let before = kernel.log().len();
            apply(&mut kernel, op).unwrap();
            for entry in &kernel.log()[before..] {
                match &entry.event.body {
                    EventBody::StateChanged { from, to, .. } => {
                        seen.insert(format!("{from:?}->{to:?}"));
                    }
                    EventBody::RevocationRequested { derived_from, .. } => {
                        seen.insert(if derived_from.is_some() {
                            "revoke-derived".to_owned()
                        } else {
                            "revoke-root".to_owned()
                        });
                    }
                    EventBody::Decision {
                        verdict: Verdict::Allow,
                        resource: Some(resource),
                        subject,
                        ..
                    } if resource.0 != LOW_TOOL && resource.0 != LOW_CREDENTIAL => {
                        let exposed = kernel.compartment(subject).unwrap() == Seiqr::Exposed;
                        seen.insert(format!(
                            "allow-high{}",
                            if exposed { "-exposed" } else { "" }
                        ));
                    }
                    _ => {}
                }
            }
        }
    }
    for witness in [
        "Susceptible->Exposed",
        "Exposed->Infected",
        "Exposed->Quarantined",
        "Infected->Quarantined",
        "Quarantined->Recovered",
        "Recovered->Exposed",
        "revoke-root",
        "allow-high",
        "allow-high-exposed",
    ] {
        assert!(
            seen.contains(witness),
            "never reached {witness}; saw {seen:?}"
        );
    }
}
