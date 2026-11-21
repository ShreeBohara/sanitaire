//! The gateway's decisions, shared by its MCP proxy and its AuthZEN API: one kernel, the sink
//! profiles the configuration gives each server's tools, and the labels on what flows.
//!
//! Node names follow the guard's: a tool is `tool://mcp/<server>/<tool>`, a server's other methods
//! are its node `mcp://<server>`, and a stateful server's stored data is `memory://mcp/<server>`.
//! Callers are their SPIFFE IDs.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
    sync::{Mutex, MutexGuard},
};

use sanitaire_kernel::label;
use sanitaire_schema::{
    Argument, Confidentiality, DelegationFacts, EdgeKind, EventBody, GateAction, GateRequest,
    Integrity, KernelConfig, Label, NodeId, NodeKind, Outcome as ActuatorOutcome, Rung, Seiqr,
    Sensitivity, SinkProfile, Verdict,
};
use serde_json::{Map, Value, json};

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
        dir: PathBuf,
        kernel: KernelConfig,
        catalog: Catalog,
        require_delegation: bool,
    ) -> Result<Self, String> {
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
                delegated,
                profiled: BTreeSet::new(),
                pins,
            }),
            catalog,
            require_delegation,
        })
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
                let argument = Argument {
                    value: Some(format!(
                        "sha256:{}",
                        sanitaire_kernel::evidence::sha256_hex(text.as_bytes())
                    )),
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
        let digest = sanitaire_kernel::evidence::sha256_hex(token.as_bytes());
        let mut inner = self.lock()?;
        if inner.delegations.get(caller) == Some(&digest) {
            return Ok(());
        }
        ensure(&mut inner, &self.catalog, caller, NodeKind::Agent)?;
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
        inner
            .ledger
            .apply(|kernel| kernel.accept_delegation(token))
            .map_err(|error| format!("the delegation token was refused ({error})"))?;
        inner.delegations.insert(caller.clone(), digest);
        inner.delegated.insert(caller.clone());
        Ok(())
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
        value: Some(format!(
            "sha256:{}",
            sanitaire_kernel::evidence::sha256_hex(text.as_bytes())
        )),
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
    Argument {
        value: a.value.or(b.value),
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
