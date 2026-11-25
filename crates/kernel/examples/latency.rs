//! Measures the Phase 2 performance targets and prints percentiles:
//!
//! - gate decisions: p99 under 100 µs, for Cedar alone and for a full kernel decision (facts,
//!   Cedar, the decision event and its hash-chain entry);
//! - exposure over a 100,000-node, 500,000-edge temporal graph: under 50 ms.
//!
//! Run with `cargo run --release -p sanitaire-kernel --example latency`.

#![allow(clippy::unwrap_used, clippy::cast_precision_loss)]

use std::{
    collections::BTreeMap,
    hint::black_box,
    time::{Duration, Instant},
};

use sanitaire_kernel::{
    Kernel,
    gate::{Facts, PolicyEngine},
    graph::Graph,
    label::{Standing, bottom},
};
use sanitaire_schema::{
    Argument, ClockConfig, Confidentiality, EdgeKind, EventId, GateAction, GateRequest, Hlc,
    KernelConfig, NodeId, NodeKind, Seiqr, Sensitivity, SinkProfile,
};

const DECISIONS: usize = 200_000;

fn node(id: &str) -> NodeId {
    NodeId(id.to_owned())
}

fn kernel() -> Kernel {
    let mut kernel = Kernel::new(KernelConfig {
        kernel: node("spiffe://bench/kernel"),
        episode: "latency".to_owned(),
        clock: ClockConfig::System,
        key_seed: Some("11".repeat(32)),
        policies: String::new(),
        trusted_kernels: Vec::new(),
        trust_domains: std::collections::BTreeMap::new(),
    })
    .unwrap();
    kernel
        .register_node(node("agent://a"), NodeKind::Agent, None, None)
        .unwrap();
    kernel
        .register_node(node("tool://git/push"), NodeKind::Tool, None, None)
        .unwrap();
    kernel
        .register_sink(SinkProfile {
            sink: node("tool://git/push"),
            sensitivity: Sensitivity::High,
            authority_args: Some(vec!["repo".to_owned(), "branch".to_owned()]),
            refined: true,
            accepts: Confidentiality::Internal,
            escalate: false,
            types: Default::default(),
        })
        .unwrap();
    kernel
}

fn report(name: &str, mut samples: Vec<Duration>) {
    samples.sort_unstable();
    let at = |q: f64| samples[((samples.len() as f64 - 1.0) * q) as usize];
    println!(
        "{name:<34} n={:<7} p50={:>8.2?} p90={:>8.2?} p99={:>8.2?} p99.9={:>8.2?} max={:>8.2?}",
        samples.len(),
        at(0.50),
        at(0.90),
        at(0.99),
        at(0.999),
        samples[samples.len() - 1],
    );
}

fn main() {
    let engine = PolicyEngine::new("").unwrap();
    let facts = Facts {
        compartment: Seiqr::Susceptible,
        sensitivity: Sensitivity::High,
        refined: true,
        authority: Standing::Trusted,
        confidentiality_ok: true,
        escalate: false,
        in_scope: true,
    };
    let (subject, tool) = (node("agent://a"), node("tool://git/push"));
    let samples = (0..DECISIONS)
        .map(|_| {
            let start = Instant::now();
            black_box(
                engine
                    .evaluate(&subject, GateAction::CallTool, &tool, black_box(&facts))
                    .unwrap(),
            );
            start.elapsed()
        })
        .collect();
    report("cedar evaluate", samples);

    let argument = || Argument {
        value: Some("sha256:00".to_owned()),
        data: None,
        label: bottom(),
    };
    let request = GateRequest {
        subject: subject.clone(),
        action: GateAction::CallTool,
        resource: tool.clone(),
        arguments: BTreeMap::from([
            ("repo".to_owned(), argument()),
            ("branch".to_owned(), argument()),
            ("message".to_owned(), argument()),
        ]),
        recipient: None,
    };
    let mut samples = Vec::with_capacity(DECISIONS);
    let mut current = kernel();
    for i in 0..DECISIONS {
        if i % 10_000 == 0 {
            current = kernel();
        }
        let start = Instant::now();
        black_box(current.decide(black_box(&request)).unwrap());
        samples.push(start.elapsed());
    }
    report("kernel decide (with evidence log)", samples);

    // Exposure over a large temporal graph: 100k nodes, 500k edges, 100 feeds.
    let mut state = 0x5EED_CAFE_F00D_D00Du64;
    let mut next = move |bound: u64| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state % bound
    };
    let mut graph = Graph::new();
    for i in 0..100_000u32 {
        let kind = match i % 1_000 {
            0 => NodeKind::Feed,
            1..=50 => NodeKind::Memory,
            _ => NodeKind::Agent,
        };
        graph
            .add_node(NodeId(format!("n{i}")), kind, None, None)
            .unwrap();
    }
    let kinds = [
        EdgeKind::Delegates,
        EdgeKind::Reads,
        EdgeKind::Writes,
        EdgeKind::Invokes,
    ];
    let started = Instant::now();
    for t in 0..500_000u64 {
        let (from, to) = (
            u32::try_from(next(100_000)).unwrap(),
            u32::try_from(next(100_000)).unwrap(),
        );
        let kind = kinds[usize::try_from(next(4)).unwrap()];
        let at = Hlc {
            wall_ms: t,
            logical: 0,
            node: "k".to_owned(),
        };
        graph.insert_edge(from, to, kind, false, at, EventId(String::new()));
    }
    let inserted = started.elapsed();
    println!(
        "incremental insert                 {} edges in {inserted:.2?} ({:.0} ns/edge), {} exposed",
        graph.edge_count(),
        inserted.as_nanos() as f64 / graph.edge_count() as f64,
        graph.exposed().len()
    );
    let samples = (0..10)
        .map(|_| {
            let start = Instant::now();
            graph.recompute();
            start.elapsed()
        })
        .collect();
    report("exposure recompute (100k/500k)", samples);
}
