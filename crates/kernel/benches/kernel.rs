//! Benchmarks for the Phase 2 targets: gate decisions under 100 µs at p99, and exposure over a
//! 100,000-node graph under 50 ms. Run with `cargo bench -p sanitaire-kernel`; for percentiles,
//! run `cargo run --release -p sanitaire-kernel --example latency`.

#![allow(missing_docs, clippy::unwrap_used, clippy::expect_used)]

use std::{
    collections::BTreeMap,
    hint::black_box,
    time::{Duration, Instant},
};

use criterion::{Criterion, criterion_group, criterion_main};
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

/// A small deterministic PRNG, so the benchmark graph is the same on every run.
struct XorShift(u64);

impl XorShift {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, bound: u64) -> u64 {
        self.next() % bound
    }
}

fn node(id: &str) -> NodeId {
    NodeId(id.to_owned())
}

fn fresh_kernel() -> Kernel {
    let mut kernel = Kernel::new(KernelConfig {
        kernel: node("spiffe://bench/kernel"),
        episode: "bench".to_owned(),
        clock: ClockConfig::Manual {
            start_ms: 1_794_000_000_000,
            step_ms: 1,
        },
        key_seed: Some("11".repeat(32)),
        policies: String::new(),
        trust_domains: std::collections::BTreeMap::new(),
        trusted_kernels: Vec::new(),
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

fn request() -> GateRequest {
    let argument = || Argument {
        value: Some("sha256:00".to_owned()),
        data: None,
        label: bottom(),
    };
    GateRequest {
        subject: node("agent://a"),
        action: GateAction::CallTool,
        resource: node("tool://git/push"),
        arguments: BTreeMap::from([
            ("repo".to_owned(), argument()),
            ("branch".to_owned(), argument()),
            ("message".to_owned(), argument()),
        ]),
        recipient: None,
    }
}

fn gate(c: &mut Criterion) {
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
    c.bench_function("gate/cedar_evaluate", |b| {
        b.iter(|| {
            black_box(
                engine
                    .evaluate(
                        &node("agent://a"),
                        GateAction::CallTool,
                        &node("tool://git/push"),
                        black_box(&facts),
                    )
                    .unwrap(),
            )
        });
    });

    // A full decision: facts, Cedar, the decision event, and its hash-chain entry. The kernel is
    // rebuilt every 10,000 decisions so the log does not grow without bound; rebuilding is not
    // timed.
    let request = request();
    c.bench_function("gate/kernel_decide", |b| {
        b.iter_custom(|iterations| {
            let mut total = Duration::ZERO;
            let mut kernel = fresh_kernel();
            for i in 0..iterations {
                if i % 10_000 == 0 {
                    kernel = fresh_kernel();
                }
                let start = Instant::now();
                black_box(kernel.decide(black_box(&request)).unwrap());
                total += start.elapsed();
            }
            total
        });
    });
}

/// A temporal graph of `nodes` nodes and `edges` edges in time order, with a few feeds.
fn temporal_graph(nodes: u32, edges: u32) -> (Graph, Vec<u32>) {
    let mut rng = XorShift(0x5EED_CAFE_F00D_D00D);
    let mut graph = Graph::new();
    let mut feeds = Vec::new();
    for i in 0..nodes {
        let kind = match i % 1_000 {
            0 => NodeKind::Feed,
            1..=50 => NodeKind::Memory,
            _ => NodeKind::Agent,
        };
        let ix = graph
            .add_node(NodeId(format!("n{i}")), kind, None, None)
            .unwrap();
        if kind == NodeKind::Feed {
            feeds.push(ix);
        }
    }
    let kinds = [
        EdgeKind::Delegates,
        EdgeKind::Reads,
        EdgeKind::Writes,
        EdgeKind::Invokes,
    ];
    for t in 0..edges {
        let from = u32::try_from(rng.below(u64::from(nodes))).unwrap();
        let to = u32::try_from(rng.below(u64::from(nodes))).unwrap();
        let kind = kinds[usize::try_from(rng.below(4)).unwrap()];
        let at = Hlc {
            wall_ms: u64::from(t),
            logical: 0,
            node: "k".to_owned(),
        };
        graph.insert_edge(from, to, kind, false, at, EventId(String::new()));
    }
    (graph, feeds)
}

fn exposure(c: &mut Criterion) {
    let (mut graph, feeds) = temporal_graph(100_000, 500_000);
    let mut group = c.benchmark_group("exposure");
    group.sample_size(20);
    group.bench_function("recompute_100k_nodes_500k_edges", |b| {
        b.iter(|| graph.recompute());
    });
    let sources = feeds
        .iter()
        .map(|&ix| {
            (
                ix,
                Hlc {
                    wall_ms: 0,
                    logical: 0,
                    node: "k".to_owned(),
                },
            )
        })
        .collect::<Vec<_>>();
    group.bench_function("reachable_from_100k_nodes_500k_edges", |b| {
        b.iter(|| black_box(graph.reachable_from(black_box(&sources))));
    });
    group.finish();
}

fn narrowing(c: &mut Criterion) {
    let engine = PolicyEngine::new("").unwrap();
    let proposed = r#"@id("no-push") forbid (principal, action, resource == Sanitaire::Tool::"tool://git/push");"#;
    let mut group = c.benchmark_group("policy");
    group.sample_size(10);
    group.bench_function("check_narrowing", |b| {
        b.iter(|| black_box(engine.check_narrowing(proposed, &[]).unwrap()));
    });
    group.finish();
}

criterion_group!(benches, gate, exposure, narrowing);
criterion_main!(benches);
