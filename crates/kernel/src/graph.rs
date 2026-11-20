//! The contact graph (§2) and time-respecting exposure (§2.3, §5.2).
//!
//! Nodes and append-only, timestamped edges form a temporal multigraph. A node is **exposed** from
//! the earliest causal time untrusted data reached it, where data is untrusted if its label said so,
//! if it came from a feed, or if it left a node that was already exposed. Exposure therefore travels
//! only along time-respecting paths: an edge `u → v` at time `t` carries exposure only if `u` was
//! exposed strictly before `t`.
//!
//! Exposure is maintained incrementally. Inserting an edge relaxes earliest-arrival times forward
//! from its destination, so edges may arrive in any order (as they do when logs from several
//! kernels are merged) and the result equals [`Graph::recompute`], a single pass over the edges in
//! time order. The test suite also checks both against a Datalog statement of the same rules.
//!
//! Released nodes start a new **epoch** (§9.2). Exposure is tracked per epoch, so a node's history
//! before release does not leak into its new episode.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use sanitaire_schema::{EdgeKind, EventId, Hlc, NodeId, NodeKind, Seiqr, Sensitivity};

use crate::KernelError;

/// Index of a node in a [`Graph`].
pub type Ix = u32;

/// Whether data flowing along an edge of this kind can expose its destination.
///
/// `invokes` carries arguments into a tool; tools hold no state, and their results come back as
/// separate `reads` edges labeled from the server's manifest (P2). `derives` records lineage of
/// authority, not a flow of data.
#[must_use]
pub fn carries_exposure(kind: EdgeKind) -> bool {
    matches!(
        kind,
        EdgeKind::Delegates | EdgeKind::Reads | EdgeKind::Writes | EdgeKind::Publishes
    )
}

/// Whether a node of this kind can become exposed.
///
/// Principals are the root of trust, feeds are untrusted by definition, tools and MCP servers are
/// stateless capabilities (model a stateful store as `memory`), and credentials and grants carry
/// authority rather than data.
#[must_use]
pub fn can_be_exposed(kind: NodeKind) -> bool {
    matches!(
        kind,
        NodeKind::Agent
            | NodeKind::Memory
            | NodeKind::Repo
            | NodeKind::File
            | NodeKind::CiCache
            | NodeKind::Artifact
            | NodeKind::Package
    )
}

/// A recorded flow of data.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Edge {
    /// Source node.
    pub from: Ix,
    /// Destination node.
    pub to: Ix,
    /// Kind of flow.
    pub kind: EdgeKind,
    /// The data was untrusted as it left `from`, whatever `from`'s own state: its label said so,
    /// or `from` is a feed (P1).
    pub untrusted: bool,
    /// Causal time of the flow.
    pub at: Hlc,
    /// Event that recorded it.
    pub event: EventId,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct Epoch {
    /// `None` for a node's first epoch.
    start: Option<Hlc>,
    /// Earliest exposure in this epoch, and the edge that delivered it.
    exposed: Option<(Hlc, usize)>,
}

/// A node and its state.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Node {
    /// Identifier.
    pub id: NodeId,
    /// Kind.
    pub kind: NodeKind,
    /// Sensitivity, for credentials and sinks.
    pub sensitivity: Option<Sensitivity>,
    /// Relative cost of quarantining it (§7.1).
    pub criticality: Option<u32>,
    /// Compartment (§4).
    pub compartment: Seiqr,
    out: Vec<usize>,
    inc: Vec<usize>,
    epochs: Vec<Epoch>,
}

impl Node {
    /// Earliest exposure in the current epoch.
    #[must_use]
    pub fn exposed_since(&self) -> Option<&Hlc> {
        self.epochs.last()?.exposed.as_ref().map(|(at, _)| at)
    }

    /// Index of the epoch that contains time `at`: the last epoch that started strictly before it.
    fn epoch_at(&self, at: &Hlc) -> usize {
        // Epoch 0 has no start; later starts are strictly increasing.
        self.epochs
            .partition_point(|epoch| epoch.start.as_ref().is_none_or(|start| start < at))
            .saturating_sub(1)
    }

    /// Whether this node was exposed strictly before `at`, in the epoch containing `at`.
    fn exposed_before(&self, at: &Hlc) -> bool {
        self.epochs[self.epoch_at(at)]
            .exposed
            .as_ref()
            .is_some_and(|(since, _)| since < at)
    }
}

/// Exposure reaching a node's current epoch for the first time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewlyExposed {
    /// The node.
    pub node: Ix,
    /// When exposure reached it.
    pub at: Hlc,
    /// Event of the edge that delivered it.
    pub via: EventId,
}

/// The contact graph.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct Graph {
    /// Rebuilt from `nodes` when a snapshot is read.
    #[serde(skip)]
    index: HashMap<NodeId, Ix>,
    nodes: Vec<Node>,
    edges: Vec<Edge>,
    /// Whether `edges` is sorted by time, which is the normal case for a single kernel.
    in_time_order: bool,
}

impl Graph {
    /// An empty graph.
    #[must_use]
    pub fn new() -> Self {
        Self {
            in_time_order: true,
            ..Self::default()
        }
    }

    /// Rebuilds the index of a graph read from a snapshot, and checks that every reference in it
    /// points at something that exists.
    ///
    /// # Errors
    /// Fails if a node id repeats, a node has no epoch, or an edge or adjacency entry points
    /// outside the graph.
    pub(crate) fn restore(&mut self) -> Result<(), KernelError> {
        let corrupt = |what: &str| KernelError::InvalidRequest(format!("snapshot graph: {what}"));
        self.index = HashMap::with_capacity(self.nodes.len());
        for (position, node) in self.nodes.iter().enumerate() {
            let ix = Ix::try_from(position).map_err(|_| corrupt("too many nodes"))?;
            if self.index.insert(node.id.clone(), ix).is_some() {
                return Err(corrupt(&format!("{} appears twice", node.id.0)));
            }
            if node.epochs.is_empty() {
                return Err(corrupt(&format!("{} has no epoch", node.id.0)));
            }
            let edges_exist = node
                .out
                .iter()
                .chain(&node.inc)
                .all(|edge| *edge < self.edges.len());
            let exposures_exist = node.epochs.iter().all(|epoch| {
                epoch
                    .exposed
                    .as_ref()
                    .is_none_or(|(_, edge)| *edge < self.edges.len())
            });
            if !edges_exist || !exposures_exist {
                return Err(corrupt(&format!("{} refers to a missing edge", node.id.0)));
            }
        }
        let nodes = self.nodes.len();
        if self
            .edges
            .iter()
            .any(|edge| edge.from as usize >= nodes || edge.to as usize >= nodes)
        {
            return Err(corrupt("an edge refers to a missing node"));
        }
        Ok(())
    }

    /// Number of nodes.
    #[must_use]
    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    /// Number of edges.
    #[must_use]
    pub fn edge_count(&self) -> usize {
        self.edges.len()
    }

    /// The index of a registered node.
    #[must_use]
    pub fn index_of(&self, id: &NodeId) -> Option<Ix> {
        self.index.get(id).copied()
    }

    /// The index of a registered node, or [`KernelError::UnknownNode`].
    ///
    /// # Errors
    /// Fails if the node was never registered.
    pub fn require(&self, id: &NodeId) -> Result<Ix, KernelError> {
        self.index_of(id)
            .ok_or_else(|| KernelError::UnknownNode(id.clone()))
    }

    /// The node at `ix`.
    ///
    /// # Panics
    /// Panics if `ix` did not come from this graph.
    #[must_use]
    pub fn node(&self, ix: Ix) -> &Node {
        &self.nodes[ix as usize]
    }

    /// Sets a node's compartment.
    pub fn set_compartment(&mut self, ix: Ix, compartment: Seiqr) {
        self.nodes[ix as usize].compartment = compartment;
    }

    /// Every node, in registration order.
    pub fn nodes(&self) -> impl Iterator<Item = (Ix, &Node)> {
        (0..).zip(self.nodes.iter())
    }

    /// Registers a node in compartment `susceptible`.
    ///
    /// # Errors
    /// Fails if the node is already registered.
    pub fn add_node(
        &mut self,
        id: NodeId,
        kind: NodeKind,
        sensitivity: Option<Sensitivity>,
        criticality: Option<u32>,
    ) -> Result<Ix, KernelError> {
        if self.index.contains_key(&id) {
            return Err(KernelError::InvalidRequest(format!(
                "node {} is already registered",
                id.0
            )));
        }
        let ix = Ix::try_from(self.nodes.len())
            .map_err(|_| KernelError::InvalidRequest("too many nodes".to_owned()))?;
        self.index.insert(id.clone(), ix);
        self.nodes.push(Node {
            id,
            kind,
            sensitivity,
            criticality,
            compartment: Seiqr::Susceptible,
            out: Vec::new(),
            inc: Vec::new(),
            epochs: vec![Epoch {
                start: None,
                exposed: None,
            }],
        });
        Ok(ix)
    }

    /// Records a flow and propagates exposure. Returns the nodes whose *current* epoch became
    /// exposed, in order of exposure time.
    pub fn insert_edge(
        &mut self,
        from: Ix,
        to: Ix,
        kind: EdgeKind,
        untrusted_label: bool,
        at: Hlc,
        event: EventId,
    ) -> Vec<NewlyExposed> {
        let untrusted = untrusted_label || self.nodes[from as usize].kind == NodeKind::Feed;
        let edge = self.edges.len();
        if self.edges.last().is_some_and(|last| last.at > at) {
            self.in_time_order = false;
        }
        let out = &self.nodes[from as usize].out;
        let position = out.partition_point(|&other| self.edges[other].at <= at);
        self.edges.push(Edge {
            from,
            to,
            kind,
            untrusted,
            at: at.clone(),
            event,
        });
        self.nodes[from as usize].out.insert(position, edge);
        self.nodes[to as usize].inc.push(edge);

        let mut newly = Vec::new();
        if self.transmits(edge) {
            let mut work = Vec::new();
            self.relax(to, at, edge, &mut work, &mut newly);
            while let Some((node, epoch)) = work.pop() {
                self.propagate(node, epoch, &mut work, &mut newly);
            }
        }
        newly.sort_by(|a, b| a.at.cmp(&b.at));
        newly
    }

    /// Starts a new epoch for a node at time `at` (§9.2): exposure before `at` no longer counts.
    ///
    /// # Errors
    /// Fails if `at` is not later than the node's current epoch start.
    pub fn start_epoch(&mut self, ix: Ix, at: Hlc) -> Result<(), KernelError> {
        let node = &self.nodes[ix as usize];
        if node
            .epochs
            .last()
            .and_then(|epoch| epoch.start.as_ref())
            .is_some_and(|start| *start >= at)
        {
            return Err(KernelError::InvalidRequest(
                "a new epoch must start after the current one".to_owned(),
            ));
        }
        let late_edges = node
            .inc
            .iter()
            .chain(node.out.iter())
            .any(|&edge| self.edges[edge].at > at);
        self.nodes[ix as usize].epochs.push(Epoch {
            start: Some(at),
            exposed: None,
        });
        // Edges already recorded after the new start belong to the new epoch. That only happens
        // with out-of-order input, so a full pass is an acceptable price for being exact.
        if late_edges {
            self.recompute();
        }
        Ok(())
    }

    /// Recomputes every node's exposure from scratch: one pass over the edges in time order. This
    /// is the reference the incremental algorithm must agree with.
    pub fn recompute(&mut self) {
        for node in &mut self.nodes {
            for epoch in &mut node.epochs {
                epoch.exposed = None;
            }
        }
        for edge in self.edges_in_time_order() {
            if self.transmits(edge) {
                let Edge { to, at, .. } = &self.edges[edge];
                let node = &self.nodes[*to as usize];
                let epoch = node.epoch_at(at);
                if node.epochs[epoch].exposed.is_none() {
                    let at = at.clone();
                    self.nodes[*to as usize].epochs[epoch].exposed = Some((at, edge));
                }
            }
        }
    }

    /// Every node whose current epoch is exposed, with the time and the edge event that exposed
    /// it, ordered by time then node.
    #[must_use]
    pub fn exposed(&self) -> Vec<(Ix, Hlc, EventId)> {
        let mut exposed = self
            .nodes()
            .filter_map(|(ix, node)| {
                let (at, edge) = node.epochs.last()?.exposed.as_ref()?;
                Some((ix, at.clone(), self.edges[*edge].event.clone()))
            })
            .collect::<Vec<_>>();
        exposed.sort_by(|a, b| a.1.cmp(&b.1).then(a.0.cmp(&b.0)));
        exposed
    }

    /// Every exposed `(node, epoch, since)`, including past epochs, sorted. Used to check the
    /// incremental algorithm against independent implementations.
    #[must_use]
    pub fn exposure_by_epoch(&self) -> Vec<(Ix, usize, Hlc)> {
        let mut all = Vec::new();
        for (ix, node) in self.nodes() {
            for (epoch, state) in node.epochs.iter().enumerate() {
                if let Some((since, _)) = &state.exposed {
                    all.push((ix, epoch, since.clone()));
                }
            }
        }
        all.sort();
        all
    }

    /// Earliest arrival of data from `sources` along time-respecting paths, over every recorded
    /// flow (epochs are ignored: this is a forensic trace of where data *could* have gone, §7.1).
    /// Each source is given with the time its data started spreading.
    #[must_use]
    pub fn reachable_from(&self, sources: &[(Ix, Hlc)]) -> BTreeMap<Ix, Hlc> {
        // Dense arrival times (by edge index, to avoid cloning timestamps in the hot loop).
        let mut arrival: Vec<Option<&Hlc>> = vec![None; self.nodes.len()];
        for (ix, at) in sources {
            let slot = &mut arrival[*ix as usize];
            if slot.is_none_or(|current| at < current) {
                *slot = Some(at);
            }
        }
        for edge in self.edges_in_time_order() {
            let Edge {
                from, to, kind, at, ..
            } = &self.edges[edge];
            if !carries_exposure(*kind) || !can_be_exposed(self.nodes[*to as usize].kind) {
                continue;
            }
            if arrival[*from as usize].is_some_and(|since| since < at)
                && arrival[*to as usize].is_none_or(|current| at < current)
            {
                arrival[*to as usize] = Some(at);
            }
        }
        (0..)
            .zip(arrival)
            .filter_map(|(ix, at)| Some((ix, at?.clone())))
            .collect()
    }

    /// A credential or grant and everything derived from it along `derives` edges, parents before
    /// children (§8.1, §8.2). Ties are broken by node identifier so the order is deterministic.
    #[must_use]
    pub fn derivation_closure(&self, root: Ix) -> Vec<Ix> {
        let children = |ix: Ix| {
            self.nodes[ix as usize]
                .out
                .iter()
                .map(|&edge| &self.edges[edge])
                .filter(|edge| edge.kind == EdgeKind::Derives)
                .map(|edge| edge.to)
        };
        let mut members = BTreeSet::from([root]);
        let mut stack = vec![root];
        while let Some(ix) = stack.pop() {
            for child in children(ix) {
                if members.insert(child) {
                    stack.push(child);
                }
            }
        }
        // Kahn's algorithm over the closure, so a credential with several parents comes after all
        // of them.
        let mut indegree: BTreeMap<Ix, usize> = members.iter().map(|&ix| (ix, 0)).collect();
        for &ix in &members {
            for child in children(ix) {
                if let Some(count) = indegree.get_mut(&child) {
                    *count += 1;
                }
            }
        }
        let key = |ix: &Ix| self.nodes[*ix as usize].id.clone();
        let mut ready: BTreeSet<(NodeId, Ix)> = indegree
            .iter()
            .filter(|(_, count)| **count == 0)
            .map(|(ix, _)| (key(ix), *ix))
            .collect();
        let mut order = Vec::with_capacity(members.len());
        while let Some((_, ix)) = ready.pop_first() {
            order.push(ix);
            for child in children(ix) {
                if let Some(count) = indegree.get_mut(&child) {
                    *count -= 1;
                    if *count == 0 {
                        ready.insert((key(&child), child));
                    }
                }
            }
        }
        order
    }

    /// Distinct sources of `kind` edges into `ix`, in order of first appearance.
    #[must_use]
    pub fn sources(&self, ix: Ix, kind: EdgeKind) -> Vec<Ix> {
        let mut seen = BTreeSet::new();
        self.nodes[ix as usize]
            .inc
            .iter()
            .map(|&edge| &self.edges[edge])
            .filter(|edge| edge.kind == kind && seen.insert(edge.from))
            .map(|edge| edge.from)
            .collect()
    }

    /// Whether `edge` delivers exposure to its destination, given the current state of its source.
    fn transmits(&self, edge: usize) -> bool {
        let Edge {
            from,
            to,
            kind,
            untrusted,
            at,
            ..
        } = &self.edges[edge];
        carries_exposure(*kind)
            && can_be_exposed(self.nodes[*to as usize].kind)
            && (*untrusted || self.nodes[*from as usize].exposed_before(at))
    }

    /// Lowers `node`'s exposure time in the epoch containing `at`, if `at` is earlier.
    fn relax(
        &mut self,
        node: Ix,
        at: Hlc,
        edge: usize,
        work: &mut Vec<(Ix, usize)>,
        newly: &mut Vec<NewlyExposed>,
    ) {
        let data = &mut self.nodes[node as usize];
        let epoch = data.epoch_at(&at);
        let current = epoch + 1 == data.epochs.len();
        let slot = &mut data.epochs[epoch].exposed;
        match slot {
            Some((since, _)) if *since <= at => return,
            Some(_) => {}
            None if current => newly.push(NewlyExposed {
                node,
                at: at.clone(),
                via: self.edges[edge].event.clone(),
            }),
            None => {}
        }
        *slot = Some((at, edge));
        work.push((node, epoch));
    }

    /// Pushes `node`'s exposure in `epoch` along its outgoing edges.
    fn propagate(
        &mut self,
        node: Ix,
        epoch: usize,
        work: &mut Vec<(Ix, usize)>,
        newly: &mut Vec<NewlyExposed>,
    ) {
        let data = &self.nodes[node as usize];
        let Some((since, _)) = data.epochs[epoch].exposed.clone() else {
            return;
        };
        let end = data
            .epochs
            .get(epoch + 1)
            .and_then(|next| next.start.clone());
        let first = data
            .out
            .partition_point(|&edge| self.edges[edge].at <= since);
        let targets = data.out[first..]
            .iter()
            .copied()
            .take_while(|&edge| end.as_ref().is_none_or(|end| self.edges[edge].at <= *end))
            .filter(|&edge| {
                let Edge { kind, to, .. } = &self.edges[edge];
                carries_exposure(*kind) && can_be_exposed(self.nodes[*to as usize].kind)
            })
            .map(|edge| (self.edges[edge].to, self.edges[edge].at.clone(), edge))
            .collect::<Vec<_>>();
        for (to, at, edge) in targets {
            self.relax(to, at, edge, work, newly);
        }
    }

    fn edges_in_time_order(&self) -> Vec<usize> {
        let mut order = (0..self.edges.len()).collect::<Vec<_>>();
        if !self.in_time_order {
            order.sort_by(|&a, &b| self.edges[a].at.cmp(&self.edges[b].at));
        }
        order
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn at(wall_ms: u64) -> Hlc {
        Hlc {
            wall_ms,
            logical: 0,
            node: "k".into(),
        }
    }

    fn graph(kinds: &[(&str, NodeKind)]) -> (Graph, Vec<Ix>) {
        let mut graph = Graph::new();
        let ixs = kinds
            .iter()
            .map(|(id, kind)| {
                graph
                    .add_node(NodeId((*id).to_owned()), *kind, None, None)
                    .unwrap()
            })
            .collect();
        (graph, ixs)
    }

    fn edge(graph: &mut Graph, from: Ix, to: Ix, untrusted: bool, t: u64) -> Vec<Ix> {
        graph
            .insert_edge(
                from,
                to,
                EdgeKind::Delegates,
                untrusted,
                at(t),
                EventId(format!("e{t}")),
            )
            .into_iter()
            .map(|newly| newly.node)
            .collect()
    }

    #[test]
    fn exposure_follows_time_respecting_paths_only() {
        let (mut g, ix) = graph(&[
            ("feed", NodeKind::Feed),
            ("a", NodeKind::Agent),
            ("b", NodeKind::Agent),
            ("c", NodeKind::Agent),
        ]);
        // b → c happens before a is exposed, so it carries nothing.
        assert!(edge(&mut g, ix[2], ix[3], false, 1).is_empty());
        assert!(edge(&mut g, ix[1], ix[2], false, 2).is_empty());
        // The feed's data is untrusted even though this label says otherwise (P1).
        assert_eq!(edge(&mut g, ix[0], ix[1], false, 3), vec![ix[1]]);
        assert_eq!(g.node(ix[1]).exposed_since(), Some(&at(3)));
        assert_eq!(g.node(ix[2]).exposed_since(), None);
        assert_eq!(edge(&mut g, ix[1], ix[3], false, 4), vec![ix[3]]);
    }

    #[test]
    fn a_late_edge_lowers_exposure_downstream() {
        let (mut g, ix) = graph(&[
            ("feed", NodeKind::Feed),
            ("a", NodeKind::Agent),
            ("b", NodeKind::Agent),
        ]);
        assert!(edge(&mut g, ix[1], ix[2], false, 5).is_empty());
        // Arrives late, but happened at t=1: a was exposed before a → b at t=5.
        assert_eq!(edge(&mut g, ix[0], ix[1], true, 1), vec![ix[1], ix[2]]);
        assert_eq!(g.node(ix[2]).exposed_since(), Some(&at(5)));
        let incremental = g.exposed();
        g.recompute();
        assert_eq!(g.exposed(), incremental);
    }

    #[test]
    fn release_starts_a_clean_epoch() {
        let (mut g, ix) = graph(&[("feed", NodeKind::Feed), ("a", NodeKind::Agent)]);
        edge(&mut g, ix[0], ix[1], true, 1);
        g.start_epoch(ix[1], at(2)).unwrap();
        assert_eq!(g.node(ix[1]).exposed_since(), None);
        assert_eq!(edge(&mut g, ix[0], ix[1], true, 3), vec![ix[1]]);
    }

    #[test]
    fn derivation_closure_lists_parents_first() {
        let (mut g, ix) = graph(&[
            ("grant", NodeKind::Grant),
            ("a", NodeKind::Credential),
            ("b", NodeKind::Credential),
            ("c", NodeKind::Credential),
        ]);
        let derive = |g: &mut Graph, from: Ix, to: Ix, t: u64| {
            g.insert_edge(
                from,
                to,
                EdgeKind::Derives,
                false,
                at(t),
                EventId(format!("d{t}")),
            );
        };
        derive(&mut g, ix[0], ix[1], 1);
        derive(&mut g, ix[0], ix[3], 2);
        derive(&mut g, ix[1], ix[2], 3);
        derive(&mut g, ix[2], ix[3], 4); // c has two parents: grant and b
        assert_eq!(
            g.derivation_closure(ix[0]),
            vec![ix[0], ix[1], ix[2], ix[3]]
        );
        assert_eq!(g.derivation_closure(ix[2]), vec![ix[2], ix[3]]);
    }
}
