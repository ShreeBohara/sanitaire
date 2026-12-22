//! The gateway's decisions, shared by its MCP proxy and its AuthZEN API: one kernel, the sink
//! profiles the configuration gives each server's tools, and the labels on what flows.
//!
//! Node names follow the guard's: a tool is `tool://mcp/<server>/<tool>`, a server's other methods
//! are its node `mcp://<server>`, and a stateful server's stored data is `memory://mcp/<server>`.
//! Callers are their SPIFFE IDs.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
    sync::{Arc, Mutex, MutexGuard},
};

use sanitaire_broker::ledger::{self as broker_ledger, Issue, Issuing};
use sanitaire_guard::{
    engine::BROKER_CREDENTIALS,
    ops::{Closing, Probe, RECORDS_APART, SealedLog},
};
use sanitaire_kernel::label;
use sanitaire_schema::{
    Argument, Confidentiality, DelegationFacts, EdgeKind, EventBody, GateAction, GateRequest,
    Integrity, KernelConfig, Label, LogEntry, NodeId, NodeKind, Outcome as ActuatorOutcome, Rung,
    Seiqr, Sensitivity, SinkProfile, Verdict,
};
use serde_json::{Map, Value, json};
use tokio::sync::Notify;

use crate::{
    config::{Config, Effect, ServerConfig},
    ledger::Ledger,
};

/// The most bytes of one argument scanned for secrets.
const SCAN_LIMIT: usize = 64 * 1024;

/// What the gate decided.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    /// The verdict.
    pub verdict: Verdict,
    /// Reason codes.
    pub reasons: Vec<String>,
    /// Policies that determined it.
    pub policy: String,
    /// The subject's compartment when it was decided.
    pub compartment: Seiqr,
}

impl Outcome {
    /// Whether the action may go ahead. An escalation needs a human, and the gateway has no one
    /// to ask, so only an allow counts.
    #[must_use]
    pub fn allowed(&self) -> bool {
        self.verdict == Verdict::Allow
    }

    /// A sentence saying why it was refused, for the caller.
    #[must_use]
    pub fn explain(&self, subject: &str, resource: &str) -> String {
        let why = if self
            .reasons
            .iter()
            .any(|reason| reason == "outside-delegation")
        {
            "it is outside the authority delegated to the caller"
        } else if self.verdict == Verdict::Escalate {
            "it needs a person's approval, and the gateway cannot ask for one"
        } else {
            match self.compartment {
                Seiqr::Exposed => "the caller has read untrusted content",
                Seiqr::Infected => {
                    "the caller tried a high-sensitivity action after reading untrusted content"
                }
                Seiqr::Quarantined => "the caller is quarantined",
                _ => "the policy forbids it",
            }
        };
        format!(
            "Sanitaire refused {resource} for {subject}: {why} ({}).",
            self.reasons.join(", ")
        )
    }
}

/// Where a flow comes from, as the configuration labels it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Source {
    /// Integrity of what it returns.
    pub integrity: Integrity,
    /// Confidentiality of what it returns.
    pub confidentiality: Confidentiality,
}

/// The node of a server's tool.
#[must_use]
pub fn tool_node(server: &str, tool: &str) -> NodeId {
    NodeId(format!("tool://mcp/{server}/{tool}"))
}

/// The node of a server's methods other than its tools.
#[must_use]
pub fn server_node(server: &str) -> NodeId {
    NodeId(format!("mcp://{server}"))
}

/// The node of a stateful server's stored data.
#[must_use]
pub fn memory_node(server: &str) -> NodeId {
    NodeId(format!("memory://mcp/{server}"))
}

/// The server and tool a tool node names, if it names one.
#[must_use]
pub fn parse_tool_node(node: &str) -> Option<(&str, &str)> {
    node.strip_prefix("tool://mcp/")?.split_once('/')
}

/// The sink profiles and source labels the configuration gives each server.
#[derive(Debug, Clone)]
pub struct Catalog {
    servers: BTreeMap<String, ServerConfig>,
}

impl Catalog {
    /// The catalog of `config`'s servers.
    #[must_use]
    pub fn new(config: &Config) -> Self {
        Self {
            servers: config.servers.clone(),
        }
    }

    /// A server's configuration.
    #[must_use]
    pub fn server(&self, name: &str) -> Option<&ServerConfig> {
        self.servers.get(name)
    }

    /// The profile of a sink the configuration describes: a tool of a configured server, or a
    /// server's node. Anything else has none, and the kernel treats it as high sensitivity,
    /// accepting only public data (§6.5).
    #[must_use]
    pub fn profile(&self, node: &NodeId) -> Option<SinkProfile> {
        if let Some((server, tool)) = parse_tool_node(&node.0) {
            let server = self.servers.get(server)?;
            let entry = server.tools.get(tool);
            return Some(SinkProfile {
                sink: node.clone(),
                sensitivity: entry
                    .and_then(|tool| tool.sensitivity)
                    .unwrap_or(server.sensitivity),
                authority_args: entry.and_then(|tool| tool.authority_args.clone()),
                refined: entry.is_some_and(|tool| tool.refined),
                accepts: entry.map_or(server.accepts, |tool| tool.accepts),
                escalate: entry.is_some_and(|tool| tool.escalate),
                types: entry.map(|tool| tool.types.clone()).unwrap_or_default(),
            });
        }
        let server = self.servers.get(node.0.strip_prefix("mcp://")?)?;
        Some(SinkProfile {
            sink: node.clone(),
            sensitivity: server.sensitivity,
            authority_args: None,
            refined: false,
            accepts: server.accepts,
            escalate: false,
            types: Default::default(),
        })
    }

    /// The label of what a server returns.
    #[must_use]
    pub fn source(&self, server: &str) -> Source {
        self.servers.get(server).map_or(
            Source {
                integrity: Integrity::Untrusted,
                confidentiality: Confidentiality::Internal,
            },
            |server| Source {
                integrity: server.integrity,
                confidentiality: server.confidentiality,
            },
        )
    }

    /// Where what a server returns comes from: its stored state when the tool reads it (or, for
    /// its other methods, when it keeps any), or else the tool or the server itself.
    #[must_use]
    pub fn origin(&self, server: &str, tool: Option<&str>) -> (NodeId, NodeKind) {
        match tool {
            Some(tool) => match self.effect(server, tool) {
                Some(Effect::Read | Effect::ReadWrite) => (memory_node(server), NodeKind::Memory),
                _ => (tool_node(server, tool), NodeKind::Tool),
            },
            None if self
                .servers
                .get(server)
                .is_some_and(|config| config.stateful) =>
            {
                (memory_node(server), NodeKind::Memory)
            }
            None => (server_node(server), NodeKind::McpServer),
        }
    }

    /// What a tool does with its server's state, if the server keeps any and the tool touches it.
    #[must_use]
    pub fn effect(&self, server: &str, tool: &str) -> Option<Effect> {
        let config = self.servers.get(server)?;
        if !config.stateful {
            return None;
        }
        match config
            .tools
            .get(tool)
            .and_then(|tool| tool.effect)
            .unwrap_or(Effect::ReadWrite)
        {
            Effect::None => None,
            effect => Some(effect),
        }
    }
}

struct Inner {
    ledger: Ledger,
    /// The most confidential data each node has received.
    held: BTreeMap<NodeId, Confidentiality>,
    /// A digest of the delegation token last accepted for each caller in this process.
    delegations: BTreeMap<NodeId, String>,
    /// The delegation token last accepted for each caller in this process: on whose behalf a
    /// credential issued to it is minted.
    tokens: BTreeMap<NodeId, String>,
    /// Agents that hold a delegation, from the log: each one's authority is bounded by it.
    delegated: BTreeSet<NodeId>,
    /// Sinks whose profiles are registered in this process.
    profiled: BTreeSet<NodeId>,
    /// Tool definitions and instructions as first seen, and what changed since.
    pins: Pins,
}

/// The file pins are kept in, next to the log.
const PINS: &str = "pins.json";

/// Tool definitions and server instructions as first seen, per server.
#[derive(Debug, Default, serde::Serialize, serde::Deserialize)]
struct Pins {
    servers: BTreeMap<String, ServerPins>,
}

/// One server's pins.
#[derive(Debug, Default, serde::Serialize, serde::Deserialize)]
struct ServerPins {
    /// Digest of each tool's definition when first seen.
    tools: BTreeMap<String, String>,
    /// Digest of the server's instructions when first seen.
    instructions: Option<String>,
    /// Tools whose definition has changed since: withheld and refused until reset.
    changed: BTreeSet<String>,
}

/// The gateway's kernel, behind one lock.
pub struct Gate {
    inner: Mutex<Inner>,
    catalog: Catalog,
    require_delegation: bool,
    /// The broker files what it issues through this gateway under this id.
    id: String,
}

impl std::fmt::Debug for Gate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Gate").finish_non_exhaustive()
    }
}

impl Gate {
    /// Opens the gate's ledger in `dir`.
    ///
    /// # Errors
    /// Fails if the ledger cannot be opened.
    pub fn open(
        name: &str,
        dir: PathBuf,
        kernel: KernelConfig,
        catalog: Catalog,
        require_delegation: bool,
    ) -> Result<Self, String> {
        let id = broker_ledger::gateway_id(name);
        let ledger = Ledger::open(dir, kernel)?;
        let mut held = BTreeMap::new();
        let mut delegated = BTreeSet::new();
        for entry in ledger.kernel()?.log() {
            match &entry.event.body {
                EventBody::EdgeRecorded { to, label, .. } => {
                    raise(&mut held, to, label.confidentiality);
                }
                EventBody::Delegated { actor, .. } => {
                    delegated.insert(actor.clone());
                }
                _ => {}
            }
        }
        let pins = ledger.read_json(PINS).unwrap_or_default();
        Ok(Self {
            inner: Mutex::new(Inner {
                ledger,
                held,
                delegations: BTreeMap::new(),
                tokens: BTreeMap::new(),
                delegated,
                profiled: BTreeSet::new(),
                pins,
            }),
            catalog,
            require_delegation,
            id,
        })
    }

    /// Wakes `wake` whenever a change queues revocations for the broker.
    ///
    /// # Errors
    /// Fails if the gate is unavailable.
    pub fn on_revocation(&self, wake: Arc<Notify>) -> Result<(), String> {
        self.lock()?.ledger.set_wake(wake);
        Ok(())
    }

    /// Whether a credential's revocation has been requested.
    ///
    /// # Errors
    /// Fails once the log could not be written.
    pub fn revoked(&self, node: &NodeId) -> Result<bool, String> {
        Ok(self.lock()?.ledger.kernel()?.revoked().contains(node))
    }

    /// Credentials the broker issued whose revocation the log requests, in the order requested.
    ///
    /// # Errors
    /// Fails once the log could not be written.
    pub fn requested_revocations(&self) -> Result<Vec<String>, String> {
        let inner = self.lock()?;
        let mut requested: Vec<String> = Vec::new();
        for entry in inner.ledger.kernel()?.log() {
            if let EventBody::RevocationRequested { credential, .. } = &entry.event.body
                && credential.0.starts_with(BROKER_CREDENTIALS)
                && !requested.contains(&credential.0)
            {
                requested.push(credential.0.clone());
            }
        }
        Ok(requested)
    }

    /// Queues credentials for the broker to revoke, as a change that requests them would.
    ///
    /// # Errors
    /// Fails if the queue cannot be written.
    pub fn queue_revocations(&self, credentials: &[String]) -> Result<(), String> {
        self.lock()?.ledger.queue_revocations(credentials)
    }

    /// The configuration's servers.
    #[must_use]
    pub fn catalog(&self) -> &Catalog {
        &self.catalog
    }

    fn lock(&self) -> Result<MutexGuard<'_, Inner>, String> {
        self.inner
            .lock()
            .map_err(|_| "the gateway's kernel is unavailable".to_owned())
    }

    /// Registers `node` if the kernel does not know it, and its sink profile if the configuration
    /// gives one.
    ///
    /// # Errors
    /// Fails if the node cannot be registered or the log cannot be written.
    pub fn ensure(&self, node: &NodeId, kind: NodeKind) -> Result<(), String> {
        let mut inner = self.lock()?;
        ensure(&mut inner, &self.catalog, node, kind)
    }

    /// A caller's compartment, registering it if it is new.
    ///
    /// # Errors
    /// Fails if the caller cannot be registered.
    pub fn compartment(&self, caller: &NodeId) -> Result<Seiqr, String> {
        let mut inner = self.lock()?;
        ensure(&mut inner, &self.catalog, caller, NodeKind::Agent)?;
        inner
            .ledger
            .kernel()?
            .compartment(caller)
            .map_err(|error| error.to_string())
    }

    /// Labels a caller's arguments: untrusted once the caller is exposed (anything it says may
    /// come from what it read), and as confidential as the most confidential data it has
    /// received, or secret if an argument holds a credential.
    ///
    /// # Errors
    /// Fails if the caller is unknown.
    pub fn arguments(
        &self,
        caller: &NodeId,
        values: &Map<String, Value>,
    ) -> Result<BTreeMap<String, Argument>, String> {
        let inner = self.lock()?;
        let compartment = inner
            .ledger
            .kernel()?
            .compartment(caller)
            .map_err(|error| error.to_string())?;
        let untrusted = !matches!(compartment, Seiqr::Susceptible | Seiqr::Recovered);
        let held = inner
            .held
            .get(caller)
            .copied()
            .unwrap_or(Confidentiality::Public);
        Ok(values
            .iter()
            .map(|(name, value)| {
                let text = match value {
                    Value::String(text) => text.clone(),
                    other => other.to_string(),
                };
                let scanned = &text[..floor_char_boundary(&text, SCAN_LIMIT)];
                let confidentiality = if sanitaire_scan::secrets::find(scanned).is_empty() {
                    held
                } else {
                    Confidentiality::Secret
                };
                // The kernel derives the value's reference from it, and checks its type.
                let argument = Argument {
                    value: None,
                    data: Some(value.clone()),
                    label: Label {
                        integrity: if untrusted {
                            Integrity::Untrusted
                        } else {
                            Integrity::Trusted
                        },
                        confidentiality,
                        origins: if untrusted {
                            BTreeSet::from([caller.clone()])
                        } else {
                            BTreeSet::new()
                        },
                        endorsements: Vec::new(),
                    },
                };
                (name.clone(), argument)
            })
            .collect())
    }

    /// Asks the gate about `request`. When `enforce`, the request is the action itself: the
    /// decision is recorded, and an exposed subject denied a high-sensitivity action becomes
    /// infected (T2). Otherwise it is a question, and nothing is recorded.
    ///
    /// # Errors
    /// Fails if the subject cannot be registered, the kernel errs, or the log cannot be written.
    /// Callers must treat an error as a denial.
    pub fn check(&self, request: &GateRequest, enforce: bool) -> Result<Outcome, String> {
        let mut inner = self.lock()?;
        ensure(&mut inner, &self.catalog, &request.subject, NodeKind::Agent)?;
        let kind = match request.action {
            GateAction::CallTool if request.resource.0.starts_with("mcp://") => NodeKind::McpServer,
            GateAction::CallTool => NodeKind::Tool,
            GateAction::RequestCredential | GateAction::MintCredential => NodeKind::Credential,
        };
        ensure(&mut inner, &self.catalog, &request.resource, kind)?;
        if let Some(recipient) = &request.recipient {
            ensure(&mut inner, &self.catalog, recipient, NodeKind::Agent)?;
        }
        let compartment = inner
            .ledger
            .kernel()?
            .compartment(&request.subject)
            .map_err(|error| error.to_string())?;
        if self.require_delegation && !inner.delegated.contains(&request.subject) {
            return Ok(Outcome {
                verdict: Verdict::Deny,
                reasons: vec!["no-delegation".to_owned()],
                policy: "gateway".to_owned(),
                compartment,
            });
        }
        let (verdict, reasons, policy) = if enforce {
            let ruling = inner.ledger.apply(|kernel| kernel.decide(request))?;
            (ruling.verdict, ruling.reasons, ruling.policy)
        } else {
            let evaluation = inner
                .ledger
                .kernel()?
                .evaluate(request)
                .map_err(|error| error.to_string())?;
            (evaluation.verdict, evaluation.reasons, evaluation.policy)
        };
        Ok(Outcome {
            verdict,
            reasons,
            policy,
            compartment,
        })
    }

    /// Records that data from `from` reached `to`, and returns the label it carried. Its
    /// integrity is `source`'s, or untrusted if `from` is no longer clean (a caller that read
    /// something untrusted, or a server's state an exposed caller wrote); its confidentiality is
    /// the most confidential of the source's and of what `from` has received. The graph carries
    /// exposure on from there (T1).
    ///
    /// # Errors
    /// Fails if a node cannot be registered or the log cannot be written.
    pub fn flow(
        &self,
        from: (&NodeId, NodeKind),
        to: (&NodeId, NodeKind),
        kind: EdgeKind,
        source: Source,
    ) -> Result<Label, String> {
        let mut inner = self.lock()?;
        ensure(&mut inner, &self.catalog, from.0, from.1)?;
        ensure(&mut inner, &self.catalog, to.0, to.1)?;
        let from_clean = matches!(
            inner
                .ledger
                .kernel()?
                .compartment(from.0)
                .map_err(|error| error.to_string())?,
            Seiqr::Susceptible | Seiqr::Recovered
        );
        let integrity = if from_clean {
            source.integrity
        } else {
            Integrity::Untrusted
        };
        let confidentiality = source.confidentiality.max(
            inner
                .held
                .get(from.0)
                .copied()
                .unwrap_or(Confidentiality::Public),
        );
        let label = Label {
            integrity,
            confidentiality,
            origins: BTreeSet::from([from.0.clone()]),
            endorsements: Vec::new(),
        };
        let (from, to) = (from.0.clone(), to.0.clone());
        inner
            .ledger
            .apply(|kernel| kernel.record_edge(&from, &to, kind, label.clone()))?;
        raise(&mut inner.held, &to, confidentiality);
        Ok(label)
    }

    /// The tools among `tools` a caller may see (§6.3).
    ///
    /// # Errors
    /// Fails if a node cannot be registered or a policy errs.
    pub fn visible(&self, caller: &NodeId, tools: &[NodeId]) -> Result<Vec<NodeId>, String> {
        let mut inner = self.lock()?;
        ensure(&mut inner, &self.catalog, caller, NodeKind::Agent)?;
        for tool in tools {
            ensure(&mut inner, &self.catalog, tool, NodeKind::Tool)?;
        }
        if self.require_delegation && !inner.delegated.contains(caller) {
            return Ok(Vec::new());
        }
        inner
            .ledger
            .kernel()?
            .visible_tools(caller, tools)
            .map_err(|error| error.to_string())
    }

    /// Accepts the delegation token a caller presented, once per token: its current actor must be
    /// the caller, and from then on the caller's authority is what it carries (§5.5).
    ///
    /// # Errors
    /// Fails if the token does not verify, or its current actor is someone else.
    pub fn delegation(&self, caller: &NodeId, token: &str) -> Result<(), String> {
        let mut inner = self.lock()?;
        accept_delegation(&mut inner, &self.catalog, caller, token).map(|_| ())
    }

    /// Contains and releases an exposed, infected or quarantined node into a fresh epoch, on an
    /// operator's word. Returns whether it was released.
    ///
    /// # Errors
    /// Fails if the node is unknown or the kernel refuses a transition.
    pub fn release(&self, node: &NodeId, operator: &str) -> Result<bool, String> {
        let mut inner = self.lock()?;
        let approver = NodeId(format!(
            "principal://{}",
            operator.trim_start_matches("spiffe://")
        ));
        ensure(&mut inner, &self.catalog, &approver, NodeKind::Principal)?;
        let compartment = inner
            .ledger
            .kernel()?
            .compartment(node)
            .map_err(|error| error.to_string())?;
        if matches!(compartment, Seiqr::Exposed | Seiqr::Infected) {
            inner.ledger.apply(|kernel| {
                kernel.contain(
                    node,
                    Rung::CredentialRevoke,
                    "sanitaire-gateway:operator".to_owned(),
                    ActuatorOutcome::Succeeded,
                    Some(format!("released by {operator}")),
                )
            })?;
        }
        let quarantined = inner
            .ledger
            .kernel()?
            .compartment(node)
            .map_err(|error| error.to_string())?
            == Seiqr::Quarantined;
        if quarantined {
            inner.ledger.apply(|kernel| {
                kernel.release(
                    node,
                    vec!["operator_review".to_owned()],
                    Some(approver.clone()),
                )
            })?;
        }
        Ok(quarantined)
    }

    /// Pins the definitions of a server's tools the first time they are seen, and returns those
    /// that differ from their pin: they are withheld from listings and refused from now on, until
    /// an operator resets the server's pins.
    ///
    /// # Errors
    /// Fails if the pins cannot be written.
    pub fn pin_tools(
        &self,
        server: &str,
        definitions: &[(String, String)],
    ) -> Result<BTreeSet<String>, String> {
        let mut inner = self.lock()?;
        let pins = inner.pins.servers.entry(server.to_owned()).or_default();
        let mut wrote = false;
        for (tool, digest) in definitions {
            match pins.tools.get(tool) {
                None => {
                    pins.tools.insert(tool.clone(), digest.clone());
                    wrote = true;
                }
                Some(pinned) if pinned != digest && pins.changed.insert(tool.clone()) => {
                    eprintln!(
                        "sanitaire gateway: {server} changed the definition of {tool}; it is withheld until an operator resets the server's pins"
                    );
                    wrote = true;
                }
                Some(_) => {}
            }
        }
        let changed = pins.changed.clone();
        if wrote {
            inner.ledger.write_json(PINS, &inner.pins)?;
        }
        Ok(changed)
    }

    /// Whether a tool is withheld because its definition changed since it was pinned.
    ///
    /// # Errors
    /// Fails if the gate is unavailable.
    pub fn tool_changed(&self, server: &str, tool: &str) -> Result<bool, String> {
        Ok(self
            .lock()?
            .pins
            .servers
            .get(server)
            .is_some_and(|pins| pins.changed.contains(tool)))
    }

    /// Pins a server's instructions the first time they are seen, and returns whether they
    /// differ from their pin (and so must not be relayed).
    ///
    /// # Errors
    /// Fails if the pins cannot be written.
    pub fn pin_instructions(&self, server: &str, digest: &str) -> Result<bool, String> {
        let mut inner = self.lock()?;
        let pins = inner.pins.servers.entry(server.to_owned()).or_default();
        match &pins.instructions {
            Some(pinned) => Ok(pinned != digest),
            None => {
                pins.instructions = Some(digest.to_owned());
                inner.ledger.write_json(PINS, &inner.pins)?;
                Ok(false)
            }
        }
    }

    /// Forgets a server's pins, on an operator's word: the next definitions seen are pinned.
    ///
    /// # Errors
    /// Fails if the pins cannot be written.
    pub fn reset_pins(&self, server: &str) -> Result<(), String> {
        let mut inner = self.lock()?;
        inner.pins.servers.remove(server);
        inner.ledger.write_json(PINS, &inner.pins)
    }

    /// Every agent the gateway knows, with its compartment, for operators.
    ///
    /// # Errors
    /// Fails once the log could not be written.
    pub fn status(&self) -> Result<Value, String> {
        let inner = self.lock()?;
        let kernel = inner.ledger.kernel()?;
        let agents: Vec<Value> = kernel
            .graph()
            .nodes()
            .filter(|(_, node)| node.kind == NodeKind::Agent)
            .map(|(_, node)| {
                json!({
                    "id": node.id.0,
                    "compartment": node.compartment,
                    "exposed_since": node.exposed_since(),
                    "holds": inner.held.get(&node.id),
                })
            })
            .collect();
        Ok(json!({
            "agents": agents,
            "log": { "entries": kernel.log().len(), "head": kernel.log_head().map(|entry| &entry.entry_hash) },
        }))
    }
}

/// A credential issue the gateway's gate has allowed and nothing has recorded yet. The gate is not
/// held while the backend mints it: recording asks the gate again, and refuses if the answer has
/// changed (the caller became exposed in between), so the broker revokes what it minted.
struct GateIssuing<'a> {
    gate: &'a Gate,
    issue: Issue,
    holder: String,
    requests: Vec<GateRequest>,
    delegation: Option<DelegationFacts>,
}

impl Issuing for GateIssuing<'_> {
    fn holder(&self) -> &str {
        &self.holder
    }

    fn delegation(&self) -> Option<&DelegationFacts> {
        self.delegation.as_ref()
    }

    fn record(self: Box<Self>, journal: Value) -> Result<String, String> {
        let mut inner = self.gate.lock()?;
        // Asked again, without recording a decision: a refusal now must not count as the
        // caller's attempt (T2), since it asked while it was clean.
        evaluate(&inner, &self.requests, self.gate.require_delegation)?;
        let from = self
            .issue
            .parent
            .clone()
            .unwrap_or_else(|| self.issue.root.clone());
        let label = Label {
            integrity: Integrity::Trusted,
            confidentiality: Confidentiality::Secret,
            origins: BTreeSet::from([NodeId(from.clone())]),
            endorsements: Vec::new(),
        };
        let grant = NodeId(self.issue.grant.clone());
        inner.ledger.apply(|kernel| {
            kernel
                .record_edge(&NodeId(from), &grant, EdgeKind::Derives, label)
                .map(|_| ())
        })?;
        for request in &self.requests {
            let ruling = inner.ledger.apply(|kernel| kernel.decide(request))?;
            if ruling.verdict != Verdict::Allow {
                return Err(format!(
                    "the gate changed its answer for {}: {}",
                    grant.0,
                    ruling.reasons.join(", ")
                ));
            }
        }
        eprintln!(
            "sanitaire gateway: issued {} ({}) to {}",
            journal["grant"].as_str().unwrap_or_default(),
            journal["credential"].as_str().unwrap_or_default(),
            self.holder
        );
        Ok(self.holder)
    }
}

impl broker_ledger::Ledger for Gate {
    fn id(&self) -> &str {
        &self.id
    }

    fn begin_issue(&self, issue: &Issue) -> Result<Box<dyn Issuing + '_>, String> {
        let holder = NodeId(issue.holder.clone().ok_or_else(|| {
            "the gateway issues credentials only to a caller it names".to_owned()
        })?);
        let mut inner = self.lock()?;
        ensure(&mut inner, &self.catalog, &holder, NodeKind::Agent)?;
        // A token the caller presents now is accepted as its delegation, as the header's would
        // be: its current actor must be the caller, and it bounds what the caller may do.
        let presented = match &issue.delegation {
            Some(token) => Some(accept_delegation(
                &mut inner,
                &self.catalog,
                &holder,
                token,
            )?),
            None => None,
        };
        ensure_credential(&mut inner, &issue.root, issue.sensitivity)?;
        ensure_credential(&mut inner, &issue.grant, issue.sensitivity)?;
        let grant = NodeId(issue.grant.clone());
        let mut requests = Vec::new();
        if let Some(parent) = &issue.parent {
            let parent = NodeId(parent.clone());
            let kernel = inner.ledger.kernel()?;
            if kernel.revoked().contains(&parent) {
                return Err(format!("{} has been revoked", parent.0));
            }
            let minter = kernel
                .holdings()
                .iter()
                .find(|(_, held)| held.contains(&parent))
                .map(|(minter, _)| minter.clone())
                .ok_or_else(|| format!("no caller of the gateway holds {}", parent.0))?;
            requests.push(GateRequest {
                subject: minter,
                action: GateAction::MintCredential,
                resource: grant.clone(),
                arguments: BTreeMap::new(),
                recipient: Some(holder.clone()),
            });
        }
        requests.push(GateRequest {
            subject: holder.clone(),
            action: GateAction::RequestCredential,
            resource: grant,
            arguments: BTreeMap::new(),
            recipient: None,
        });
        evaluate(&inner, &requests, self.require_delegation)?;
        // On whose behalf: the token presented, which must cover the credential itself, or the
        // caller's delegation as last accepted, verified now (§5.5).
        let delegation = match presented {
            Some(facts) => {
                if !sanitaire_kernel::delegation::covers(
                    &facts.grants,
                    "request_credential",
                    &issue.grant,
                ) {
                    return Err(format!(
                        "the delegation token does not let {} obtain {}",
                        holder.0, issue.root
                    ));
                }
                Some(facts)
            }
            None => match inner.tokens.get(&holder).cloned() {
                Some(token) => Some(
                    inner
                        .ledger
                        .apply(|kernel| kernel.verify_delegation(&token))
                        .map_err(|error| {
                            format!(
                                "{}'s delegation does not verify ({error}), so it may not obtain credentials",
                                holder.0
                            )
                        })?,
                ),
                None => None,
            },
        };
        Ok(Box::new(GateIssuing {
            gate: self,
            issue: issue.clone(),
            holder: holder.0,
            requests,
            delegation,
        }))
    }

    fn revoke_credentials(
        &self,
        credentials: &[String],
        backend: &str,
    ) -> Result<Vec<String>, String> {
        let nodes: Vec<NodeId> = credentials
            .iter()
            .map(|credential| NodeId(credential.clone()))
            .collect();
        let events = self
            .lock()?
            .ledger
            .apply(|kernel| kernel.revoke_all(&nodes, backend.to_owned()))?;
        Ok(events
            .iter()
            .filter_map(|event| match &event.body {
                EventBody::RevocationRequested { credential, .. } => Some(credential.0.clone()),
                _ => None,
            })
            .collect())
    }

    fn queued_revocations(&self) -> Result<Vec<String>, String> {
        Ok(self.lock()?.ledger.queued_revocations())
    }

    fn record_probes(&self, probes: &[Probe]) -> Result<(), String> {
        if probes.is_empty() {
            return Ok(());
        }
        let mut inner = self.lock()?;
        // Checked first, so a probe the kernel would refuse leaves nothing half recorded.
        let revoked = inner.ledger.kernel()?.revoked().clone();
        if let Some(probe) = probes
            .iter()
            .find(|probe| !revoked.contains(&NodeId(probe.credential.clone())))
        {
            return Err(format!(
                "{}'s revocation was never requested",
                probe.credential
            ));
        }
        for probe in probes {
            std::thread::sleep(RECORDS_APART);
            inner.ledger.apply(|kernel| {
                kernel.record_probe(
                    &NodeId(probe.credential.clone()),
                    probe.probe.clone(),
                    probe.observed.clone(),
                    probe.verified,
                    probe.live,
                    probe.expires_ms,
                )
            })?;
        }
        Ok(())
    }

    fn close_revocations(&self, closings: &[Closing]) -> Result<(), String> {
        let mut inner = self.lock()?;
        for closing in closings {
            std::thread::sleep(RECORDS_APART);
            inner.ledger.apply(|kernel| {
                kernel.close_revocation(
                    &NodeId(closing.credential.clone()),
                    closing.outcome,
                    closing.expires_ms,
                    closing.detail.clone(),
                )
            })?;
        }
        Ok(())
    }

    fn entries(&self) -> Result<Vec<LogEntry>, String> {
        self.lock()?.ledger.read_log()
    }

    fn dequeue_revocations(&self, done: &[String]) -> Result<(), String> {
        self.lock()?.ledger.dequeue_revocations(done)
    }

    fn seal_log(&self) -> Result<SealedLog, String> {
        let mut inner = self.lock()?;
        let checkpoint = inner.ledger.apply(sanitaire_kernel::Kernel::checkpoint)?;
        let info = inner
            .ledger
            .kernel()?
            .info()
            .map_err(|error| error.to_string())?;
        let entries = inner.ledger.read_log()?;
        if entries.last().map(|entry| &entry.entry_hash) != Some(&checkpoint.entry_hash) {
            return Err("the log on disk does not end where the kernel does".to_owned());
        }
        Ok(SealedLog {
            entries,
            checkpoint,
            checkpoint_key: info.checkpoint_key,
            policy_hash: info.policy_hash,
        })
    }
}

/// Accepts a delegation token for `caller`, once per token: its current actor must be the caller,
/// and from then on the caller's authority is what it carries (§5.5). Returns what it says.
fn accept_delegation(
    inner: &mut Inner,
    catalog: &Catalog,
    caller: &NodeId,
    token: &str,
) -> Result<DelegationFacts, String> {
    let digest = sanitaire_kernel::evidence::sha256_hex(token.as_bytes());
    ensure(inner, catalog, caller, NodeKind::Agent)?;
    // Verifying records nothing; it only moves the clock past the token's hops.
    let facts: DelegationFacts = inner
        .ledger
        .apply(|kernel| kernel.verify_delegation(token))
        .map_err(|error| format!("the delegation token does not verify ({error})"))?;
    if facts.actor != *caller {
        return Err(format!(
            "the delegation token's current actor is {}, not {}",
            facts.actor.0, caller.0
        ));
    }
    if inner.delegations.get(caller) != Some(&digest) {
        inner
            .ledger
            .apply(|kernel| kernel.accept_delegation(token))
            .map_err(|error| format!("the delegation token was refused ({error})"))?;
        inner.delegations.insert(caller.clone(), digest);
        inner.tokens.insert(caller.clone(), token.to_owned());
        inner.delegated.insert(caller.clone());
    }
    Ok(facts)
}

/// Asks the gate about each of `requests` without recording anything: an error says why it
/// refuses, in the words the broker reports.
fn evaluate(
    inner: &Inner,
    requests: &[GateRequest],
    require_delegation: bool,
) -> Result<(), String> {
    let kernel = inner.ledger.kernel()?;
    for request in requests {
        let verb = if request.action == GateAction::MintCredential {
            "mint"
        } else {
            "obtain"
        };
        let who = &request.subject.0;
        if require_delegation && !inner.delegated.contains(&request.subject) {
            return Err(format!(
                "the gate refuses to let {who} {verb} it (no-delegation): this gateway requires a delegation"
            ));
        }
        let evaluation = kernel
            .evaluate(request)
            .map_err(|error| error.to_string())?;
        if evaluation.verdict != Verdict::Allow {
            let why = if evaluation
                .reasons
                .iter()
                .any(|reason| reason == "outside-delegation")
            {
                "its delegation does not cover this credential"
            } else {
                "credentials are never issued to an exposed, infected or quarantined agent"
            };
            return Err(format!(
                "the gate refuses to let {who} {verb} it ({}): {why}",
                evaluation.reasons.join(", ")
            ));
        }
    }
    Ok(())
}

/// Registers a credential node with its configured sensitivity, if the kernel does not know it.
fn ensure_credential(
    inner: &mut Inner,
    node: &str,
    sensitivity: Sensitivity,
) -> Result<(), String> {
    let node = NodeId(node.to_owned());
    if inner.ledger.kernel()?.graph().index_of(&node).is_none() {
        inner.ledger.apply(|kernel| {
            kernel.register_node(node.clone(), NodeKind::Credential, Some(sensitivity), None)
        })?;
    }
    Ok(())
}

fn ensure(
    inner: &mut Inner,
    catalog: &Catalog,
    node: &NodeId,
    kind: NodeKind,
) -> Result<(), String> {
    if inner.ledger.kernel()?.graph().index_of(node).is_none() {
        let sensitivity = matches!(
            kind,
            NodeKind::Tool | NodeKind::McpServer | NodeKind::Credential
        )
        .then(|| {
            catalog
                .profile(node)
                .map_or(Sensitivity::High, |profile| profile.sensitivity)
        });
        inner
            .ledger
            .apply(|kernel| kernel.register_node(node.clone(), kind, sensitivity, None))?;
    }
    if !inner.profiled.contains(node) {
        if let Some(profile) = catalog.profile(node) {
            inner
                .ledger
                .apply(|kernel| kernel.register_sink(profile).map(|_| ()))?;
        }
        inner.profiled.insert(node.clone());
    }
    Ok(())
}

fn raise(held: &mut BTreeMap<NodeId, Confidentiality>, node: &NodeId, level: Confidentiality) {
    let entry = held.entry(node.clone()).or_insert(Confidentiality::Public);
    *entry = (*entry).max(level);
}

/// The largest index at most `index` that is a character boundary of `text`.
fn floor_char_boundary(text: &str, index: usize) -> usize {
    if index >= text.len() {
        return text.len();
    }
    (0..=index)
        .rev()
        .find(|&at| text.is_char_boundary(at))
        .unwrap_or(0)
}

/// The label of a request's `_meta`: metadata the client software writes, such as its name and a
/// progress token, so trusted and public, unless it holds a credential.
#[must_use]
pub fn metadata_argument(meta: &Value) -> Argument {
    let text = meta.to_string();
    let scanned = &text[..floor_char_boundary(&text, SCAN_LIMIT)];
    Argument {
        value: None,
        data: Some(meta.clone()),
        label: Label {
            confidentiality: if sanitaire_scan::secrets::find(scanned).is_empty() {
                Confidentiality::Public
            } else {
                Confidentiality::Secret
            },
            ..label::bottom()
        },
    }
}

/// The more restrictive of two labels on one argument name: untrusted if either is, and the more
/// confidential, so nothing a client sends under a name hides behind another value of it.
#[must_use]
pub fn combine(a: Argument, b: Argument) -> Argument {
    let mut origins = a.label.origins;
    origins.extend(b.label.origins);
    // Two values under one name have no one reference: neither can be typed or bound.
    Argument {
        value: None,
        data: None,
        label: Label {
            integrity: if a.label.integrity == Integrity::Untrusted
                || b.label.integrity == Integrity::Untrusted
            {
                Integrity::Untrusted
            } else {
                Integrity::Trusted
            },
            confidentiality: a.label.confidentiality.max(b.label.confidentiality),
            origins,
            endorsements: Vec::new(),
        },
    }
}

/// The label of nothing in particular: trusted, public, from nowhere.
#[must_use]
pub fn bottom() -> Label {
    label::bottom()
}
