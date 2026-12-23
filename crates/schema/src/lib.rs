//! Wire types for Sanitaire — the single source of truth for events, labels, log entries and
//! containment receipts.
//!
//! Everything here is exported as JSON Schema (`sanitaire schema export`) and code-generated into
//! TypeScript (`@sanitaire/schema`) and Pydantic (`sanitaire.schema`). The meaning of every type is
//! defined in `specs/semantics/semantics-v0.1.md`; section numbers (§) refer to that document.

use std::collections::{BTreeMap, BTreeSet};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

pub mod api;
pub mod fixtures;

pub use api::*;

/// Stable identifier of the generated JSON Schema document.
pub const SCHEMA_ID: &str = "urn:sanitaire:schema:v0.1";

/// File name of the generated JSON Schema document.
pub const SCHEMA_FILE: &str = "sanitaire.schema.json";

/// Version of the semantics a document conforms to (§1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[allow(missing_docs)]
pub enum SpecVersion {
    #[serde(rename = "0.1")]
    V0_1,
}

/// Opaque identifier of a node in the contact graph (§2.1). SPIFFE IDs are recommended for
/// agents and services, e.g. `spiffe://example.org/agent/triage-bot`.
#[derive(
    Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(transparent)]
#[schemars(inline)]
pub struct NodeId(pub String);

/// Identifier of an event, unique within its episode (§3).
#[derive(
    Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(transparent)]
#[schemars(inline)]
pub struct EventId(pub String);

/// Hybrid logical clock timestamp (§2.3), ordered by `(wall_ms, logical, node)`. It respects
/// causality across processes even when wall clocks drift. The derived order compares the fields
/// in declaration order, which is exactly that lexicographic order.
#[derive(
    Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(deny_unknown_fields)]
pub struct Hlc {
    /// Physical component: milliseconds since the Unix epoch.
    pub wall_ms: u64,
    /// Logical counter that orders events within the same millisecond.
    pub logical: u32,
    /// Identifier of the clock's owner; the final tie-breaker.
    pub node: String,
}

/// One grant of delegated authority (§5.5): an action and the resources it covers.
#[derive(
    Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    /// `call_tool`, `request_credential`, `mint_credential`, or `*` for all three.
    pub action: String,
    /// A node identifier, or a prefix followed by `*` for every node whose identifier starts with
    /// it. `*` alone covers every resource.
    pub resource: String,
}

/// A principal's binding of an authority-bearing argument to exact values (§5.5): within the
/// grant it narrows, the argument carries the principal's authority whatever its label says, when
/// its value is one of these. Values are references: `sha256:` and the lowercase hex SHA-256 of the
/// value's RFC 8785 canonical JSON.
#[derive(
    Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    /// `call_tool`, `request_credential`, `mint_credential`, or `*` for all three.
    pub action: String,
    /// A node identifier, or a prefix followed by `*`, as in a grant.
    pub resource: String,
    /// The argument it binds, e.g. `to`.
    pub argument: String,
    /// References to the values it binds the argument to.
    pub values: Vec<String>,
}

/// Kind of node in the contact graph (§2.1): `principal` (a human or accountable owner — the root
/// of trust), `agent`, `tool`, `mcp_server`, `memory` (vector stores, notes, persistence files),
/// `repo`, `file`, `ci_cache`, `artifact`, `package`, `credential`, `grant` (OAuth grants and other
/// delegated authority) and `feed` (web pages, email, issues and other external content).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum NodeKind {
    Principal,
    Agent,
    Tool,
    McpServer,
    Memory,
    Repo,
    File,
    CiCache,
    Artifact,
    Package,
    Credential,
    Grant,
    Feed,
}

/// Kind of edge (§2.2): `delegates` (a task or authority handed to another node), `reads`,
/// `writes`, `invokes` (a tool or server call), `derives` (credential lineage) and `publishes`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum EdgeKind {
    Delegates,
    Reads,
    Writes,
    Invokes,
    Derives,
    Publishes,
}

/// Node-level compartment (§4): `susceptible`, `exposed` (has read or received untrusted data),
/// `infected` (confirmed misuse), `quarantined`, and `recovered` (released after verification).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum Seiqr {
    Susceptible,
    Exposed,
    Infected,
    Quarantined,
    Recovered,
}

/// Integrity component of a label (§5.1): `trusted` (from a principal or the system itself) or
/// `untrusted`. Ordered `trusted` < `untrusted`, so join is `max`.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum Integrity {
    Trusted,
    Untrusted,
}

/// Confidentiality component of a label (§5.1), ordered `public` < `internal` < `secret`; join is
/// `max`.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum Confidentiality {
    Public,
    Internal,
    Secret,
}

/// Sensitivity of a sink or credential (§6): `low` or `high`. High-sensitivity sinks are gated
/// by the fence rule.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum Sensitivity {
    Low,
    High,
}

/// Verdict of a gate decision (§6), in the AGENT-HOOKS vocabulary: `allow`, `deny`, `escalate`
/// (ask a human) and `transform` (allow a rewritten call).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum Verdict {
    Allow,
    Deny,
    Escalate,
    Transform,
}

/// Rung of the containment ladder (§7.2), from least to most disruptive: `downgrade`,
/// `propose_only`, `egress_deny`, `credential_revoke`, `sandbox_freeze`, `kill`.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum Rung {
    Downgrade,
    ProposeOnly,
    EgressDeny,
    CredentialRevoke,
    SandboxFreeze,
    Kill,
}

/// Outcome reported by an actuator (§7.3): `succeeded`, `failed` or `pending`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum Outcome {
    Succeeded,
    Failed,
    Pending,
}

/// Why work on a revocation ended without proof (§8.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Unproven {
    /// It passed the expiry its issuer set, and no probe has seen it dead.
    Expired,
    /// Its issuer has no way to revoke it: a person must rotate it.
    CannotRevoke,
}

/// A scoped declassification (§5.3): part of an untrusted value endorsed by a deterministic
/// validator for one sink until an expiry. Endorsements never raise integrity globally.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Endorsement {
    /// Unique identifier of this endorsement.
    pub id: String,
    /// Node of the sink the endorsement applies to, e.g. `tool://npm/publish`.
    pub sink: String,
    /// Deterministic validator that accepted the value, e.g. `semver`.
    pub validator: String,
    /// Arguments of the sink the endorsement covers, e.g. `version`.
    pub fields: Vec<String>,
    /// Causal time after which the endorsement no longer applies.
    pub expires: Hlc,
}

/// Value-level provenance label (§5): integrity × confidentiality, the set of contributing
/// origins, and any scoped endorsements.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Label {
    /// Integrity of the value.
    pub integrity: Integrity,
    /// Confidentiality of the value.
    pub confidentiality: Confidentiality,
    /// Nodes whose data contributed to the value (sorted, unique).
    pub origins: BTreeSet<NodeId>,
    /// Scoped endorsements attached to the value.
    pub endorsements: Vec<Endorsement>,
}

/// Payload of an event (§3). The `type` field selects the variant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum EventBody {
    /// A node joined the contact graph (§2.1).
    #[schemars(title = "NodeRegistered")]
    NodeRegistered {
        /// The node.
        node: NodeId,
        /// Its kind.
        kind: NodeKind,
        /// Sensitivity, for credentials and sinks.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sensitivity: Option<Sensitivity>,
        /// Relative cost of quarantining this node; weights containment cuts (§7.1).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        criticality: Option<u32>,
    },
    /// Data flowed along an edge, carrying a label (§2.2).
    #[schemars(title = "EdgeRecorded")]
    EdgeRecorded {
        /// Source node.
        from: NodeId,
        /// Destination node.
        to: NodeId,
        /// Kind of flow.
        kind: EdgeKind,
        /// Label of the data that flowed.
        label: Label,
    },
    /// A node changed compartment (§4).
    #[schemars(title = "StateChanged")]
    StateChanged {
        /// The node.
        node: NodeId,
        /// Previous compartment.
        from: Seiqr,
        /// New compartment.
        to: Seiqr,
        /// Human-readable reason.
        reason: String,
        /// Events that justify the transition.
        evidence: Vec<EventId>,
    },
    /// The gate decided on an action (§6). Shaped like an AuthZEN evaluation.
    #[schemars(title = "Decision")]
    Decision {
        /// Node that attempted the action.
        subject: NodeId,
        /// Action attempted, e.g. `credential.request` or `tool.call:git_push`.
        action: String,
        /// Resource acted on, if any.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        resource: Option<NodeId>,
        /// The verdict.
        verdict: Verdict,
        /// Identifier of the policy rule that produced the verdict.
        policy: String,
        /// Human-readable reasons.
        reasons: Vec<String>,
        /// Labels of the action's arguments, keyed by argument name (§5.2).
        argument_labels: BTreeMap<String, Label>,
    },
    /// A validator endorsed part of an untrusted value for one sink (§5.3).
    #[schemars(title = "EndorsementGranted")]
    EndorsementGranted {
        /// Reference to the endorsed value.
        value: String,
        /// The endorsement.
        endorsement: Endorsement,
        /// Principal who approved it, when a human was involved.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        approved_by: Option<NodeId>,
    },
    /// An actuator applied a containment rung to a node (§7).
    #[schemars(title = "ContainmentAction")]
    ContainmentAction {
        /// Node being contained.
        target: NodeId,
        /// Rung applied.
        rung: Rung,
        /// Actuator that applied it, e.g. `docker` or `okta`.
        actuator: String,
        /// Reported outcome.
        outcome: Outcome,
        /// Actuator-specific detail.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        detail: Option<String>,
    },
    /// A credential was revoked as part of a cascade (§8).
    #[schemars(title = "RevocationRequested")]
    RevocationRequested {
        /// Credential or grant being revoked.
        credential: NodeId,
        /// Parent it was derived from, when revoked as part of a derivation closure.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        derived_from: Option<NodeId>,
        /// Position in dependency order (parents first).
        order: u32,
        /// Secret backend that performed the revocation.
        backend: String,
        /// The `state_changed` event whose fence requested it (§4.3). Absent when an operator or a
        /// broker asked for it, whatever the log shows just before.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cause: Option<EventId>,
    },
    /// A probe checked whether a revoked credential still works (§8.3).
    #[schemars(title = "RevocationProbed")]
    RevocationProbed {
        /// Credential probed.
        credential: NodeId,
        /// Probe performed, e.g. `GET https://api.github.com/user`.
        probe: String,
        /// Observed result, e.g. `401`.
        observed: String,
        /// Whether the observation proves the credential no longer works.
        verified: bool,
        /// Whether the observation shows it still works. Neither this nor `verified` when the
        /// probe could not tell, e.g. for a network error.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        live: bool,
        /// When its issuer said it expires, in milliseconds since the Unix epoch, if it does. A
        /// credential first seen dead after this may have expired rather than been revoked.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expires_ms: Option<u64>,
        /// When it was first asked for, in milliseconds since the Unix epoch, if the log took the
        /// request only later. The broker says so by its own record, which nobody signs.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        asked_ms: Option<u64>,
    },
    /// Work on a revocation ended without a probe showing the credential dead (§8.3). It is not
    /// proof, and changes no state: containment stays incomplete.
    #[schemars(title = "RevocationClosed")]
    RevocationClosed {
        /// The credential, whose revocation was requested.
        credential: NodeId,
        /// Why nothing more can be done.
        outcome: Unproven,
        /// When its issuer said it expires, in milliseconds since the Unix epoch, if it does.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expires_ms: Option<u64>,
        /// When it was first asked for, in milliseconds since the Unix epoch, if the log took the
        /// request only later. The broker says so by its own record, which nobody signs.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        asked_ms: Option<u64>,
        /// What was and was not established, for a person.
        detail: String,
    },
    /// Authority was delegated to an agent (§5.5). The agent's authority is bounded by `grants`
    /// until `expires_ms`, and ends early if any of `revocation_ids` is revoked.
    #[schemars(title = "Delegated")]
    Delegated {
        /// The principal on whose behalf the agent acts.
        principal: NodeId,
        /// Who handed the authority on: the principal, or the previous actor.
        delegator: NodeId,
        /// The agent that received it.
        actor: NodeId,
        /// The authority it received, after every hop narrowed it.
        grants: Vec<Grant>,
        /// The values its principal bound authority-bearing arguments to, within those grants.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        bindings: Vec<Binding>,
        /// When it expires, in milliseconds since the Unix epoch.
        expires_ms: u64,
        /// How many more times the agent may hand it on.
        depth_left: u32,
        /// Revocation identifiers of the delegation token's blocks, in hex, the agent's own last.
        revocation_ids: Vec<String>,
    },
    /// A delegation block was revoked (§8.4): every token that contains it is refused, and every
    /// agent whose authority came through it loses that authority.
    #[schemars(title = "DelegationRevoked")]
    DelegationRevoked {
        /// The block's revocation identifier, in hex.
        revocation_id: String,
        /// Why it was revoked.
        reason: String,
    },
    /// A quarantined node was released after meeting the release criteria (§9).
    #[schemars(title = "Released")]
    Released {
        /// The node.
        node: NodeId,
        /// Release criteria that were met.
        criteria: Vec<String>,
        /// Principal who approved the release, when required.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        approved_by: Option<NodeId>,
    },
}

/// An event in an episode (§3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Event {
    /// Semantics version.
    pub spec: SpecVersion,
    /// Event identifier.
    pub id: EventId,
    /// Episode the event belongs to; exposure is monotone within an episode (§4.2).
    pub episode: String,
    /// Causal timestamp.
    pub hlc: Hlc,
    /// Node that emitted the event: an agent, an adapter, or the control plane.
    pub actor: NodeId,
    /// Payload.
    pub body: EventBody,
}

/// An entry in the hash-chained evidence log (§10.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LogEntry {
    /// Position in the log, starting at 1.
    pub seq: u64,
    /// Hash of the previous entry (64 zero hex digits for the first entry).
    pub prev_hash: String,
    /// SHA-256 over `prev_hash` and the canonical encoding of `event`, in hex.
    pub entry_hash: String,
    /// The logged event.
    pub event: Event,
}

/// A signed checkpoint over the evidence log (§10.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Checkpoint {
    /// Sequence number of the last entry covered.
    pub seq: u64,
    /// Hash of that entry.
    pub entry_hash: String,
    /// Identifier of the signing key, e.g. `ed25519:4f2a9c1e`.
    pub key_id: String,
    /// Signature over `entry_hash`, in hex.
    pub signature: String,
    /// Causal time of the checkpoint.
    pub hlc: Hlc,
}

/// A containment receipt (§10.3): what was contained, how, and the evidence that it worked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    /// Incident identifier.
    pub incident: String,
    /// Origin of the outbreak. Absent when nothing was exposed: an operator asked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub patient_zero: Option<NodeId>,
    /// Nodes in the causally reachable exposed set (§7.1).
    pub exposed: Vec<NodeId>,
    /// Nodes in the chosen containment cut (§7.1).
    pub cut: Vec<NodeId>,
    /// Containment-action events taken.
    pub actions: Vec<EventId>,
    /// Revocation-probe events that verified the revocations.
    pub probes: Vec<EventId>,
    /// Hash of the policy set in force.
    pub policy_hash: String,
    /// Checkpoint covering every event above.
    pub checkpoint: Checkpoint,
}

/// Anchor for code generation: references every top-level wire type once. Never sent on the wire.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SchemaBundle {
    /// An event.
    pub event: Event,
    /// An evidence-log entry.
    pub log_entry: LogEntry,
    /// A signed checkpoint.
    pub checkpoint: Checkpoint,
    /// A containment receipt.
    pub receipt: Receipt,
    /// Kernel configuration.
    pub config: KernelConfig,
    /// A kernel API request.
    pub request: ApiRequest,
    /// A kernel API response.
    pub response: ApiResponse,
}

/// The JSON Schema (draft 2020-12) for [`SchemaBundle`] and every type it references.
#[must_use]
pub fn bundle_schema() -> serde_json::Value {
    let mut schema = schemars::schema_for!(SchemaBundle);
    if let Some(object) = schema.as_object_mut() {
        object.insert("$id".to_owned(), SCHEMA_ID.into());
    }
    schema.to_value()
}

/// Serializes a JSON value the way every generated file is written: two-space indentation,
/// sorted keys, and a trailing newline.
///
/// Keys are sorted explicitly rather than relying on `serde_json`'s default map: a dependency
/// elsewhere in the build can switch on `serde_json/preserve_order` through feature unification,
/// and generated files must not depend on which crates happen to be compiled together.
///
/// # Errors
/// Returns an error if the value cannot be serialized.
pub fn to_pretty_json(value: &serde_json::Value) -> Result<String, serde_json::Error> {
    fn sorted(value: &serde_json::Value) -> serde_json::Value {
        match value {
            serde_json::Value::Object(map) => {
                let mut entries = map.iter().collect::<Vec<_>>();
                entries.sort_by(|a, b| a.0.cmp(b.0));
                serde_json::Value::Object(
                    entries
                        .into_iter()
                        .map(|(key, value)| (key.clone(), sorted(value)))
                        .collect(),
                )
            }
            serde_json::Value::Array(items) => {
                serde_json::Value::Array(items.iter().map(sorted).collect())
            }
            other => other.clone(),
        }
    }
    let mut text = serde_json::to_string_pretty(&sorted(value))?;
    text.push('\n');
    Ok(text)
}
