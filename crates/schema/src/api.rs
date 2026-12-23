//! The kernel API: configuration, requests and responses that cross the language boundary.
//!
//! Every binding (Python, Node, WebAssembly) exposes the same two calls: construct a kernel from a
//! [`KernelConfig`], then `handle` an [`ApiRequest`] and get an [`ApiResponse`], both as JSON. A
//! narrow, data-only boundary keeps the bindings thin (there is little foreign-function code to get
//! wrong) and lets one conformance suite drive every runtime with the same documents.

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::{
    Binding, Checkpoint, Confidentiality, EdgeKind, Endorsement, Event, Grant, Hlc, Label,
    LogEntry, NodeId, NodeKind, Outcome, Rung, Seiqr, Sensitivity, SpecVersion, Unproven, Verdict,
};

/// Where a kernel reads physical time for its hybrid logical clock (§2.3).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum ClockConfig {
    /// The operating system's wall clock.
    #[default]
    #[schemars(title = "SystemClock")]
    System,
    /// A deterministic clock for tests and replays.
    #[schemars(title = "ManualClock")]
    Manual {
        /// The first reading, in milliseconds since the Unix epoch.
        start_ms: u64,
        /// How far each later reading advances.
        step_ms: u64,
    },
}

/// Configuration of a kernel instance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct KernelConfig {
    /// Identity of this kernel: the actor of every event it emits and its clock's node.
    pub kernel: NodeId,
    /// Episode of the events it emits (§3).
    pub episode: String,
    /// Physical time source.
    #[serde(default)]
    pub clock: ClockConfig,
    /// A 32-byte seed, in hex, from which the checkpoint and token signing keys are derived.
    /// When absent, fresh random keys are generated. Treat a seed as a secret.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_seed: Option<String>,
    /// Extra Cedar policies. They are evaluated together with the baseline sink rule, whose `forbid`
    /// policies always win, so extra policies can only narrow what the baseline permits (§6.6).
    #[serde(default)]
    pub policies: String,
    /// Token public keys, in hex, of other kernels whose provenance tokens this kernel trusts (§5.4).
    #[serde(default)]
    pub trusted_kernels: Vec<String>,
    /// Token public keys, in hex, of the kernels that may co-sign delegation hops for each SPIFFE
    /// trust domain (§5.5). A hop whose delegator belongs to a listed trust domain counts only if
    /// one of that domain's keys signed it; any other hop needs a trusted kernel's key.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub trust_domains: BTreeMap<String, Vec<String>>,
}

/// What the gate needs to know about a sink: a tool, MCP server or credential (§6.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SinkProfile {
    /// The sink's node.
    pub sink: NodeId,
    /// Sensitivity (§6.2).
    pub sensitivity: Sensitivity,
    /// Names of the authority-bearing arguments: who, where and how much (§6.1). When absent,
    /// every argument is treated as authority-bearing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authority_args: Option<Vec<String>>,
    /// Refined mode (§6.2): an exposed subject may use the sink when every authority-bearing
    /// argument is trusted or endorsed.
    #[serde(default)]
    pub refined: bool,
    /// Highest confidentiality of data the sink may receive (§6.2).
    pub accepts: Confidentiality,
    /// For susceptible or recovered subjects, escalate to a human instead of denying when an
    /// authority-bearing argument is untrusted and not endorsed (§6.2).
    #[serde(default)]
    pub escalate: bool,
    /// Types under which an untrusted authority-bearing argument is endorsed for this sink, by
    /// argument name (§5.3). The kernel checks the argument's value against its type itself.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub types: BTreeMap<String, ValueType>,
}

/// A low-capacity type that an untrusted argument may satisfy a sink's integrity requirement by
/// (§5.3). The operator declares it, choosing it so that any value of the type is harmless at the
/// sink: an attacker can choose among its values, and nothing else.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum ValueType {
    /// `true` or `false`.
    #[schemars(title = "BooleanType")]
    Boolean,
    /// One of the listed values: strings (at most 256 bytes each), integers within ±2^53, booleans
    /// or `null`; at most 256 of them. Equal means equal canonical JSON.
    #[schemars(title = "OneOfType")]
    OneOf {
        /// The values.
        values: Vec<serde_json::Value>,
    },
    /// A whole number from `minimum` to `maximum`, written without a fraction or exponent, and
    /// within ±2^53 so that it is exact.
    #[schemars(title = "IntegerType")]
    Integer {
        /// The least value accepted.
        minimum: i64,
        /// The greatest value accepted.
        maximum: i64,
    },
    /// A calendar date, `YYYY-MM-DD`.
    #[schemars(title = "DateType")]
    Date,
    /// A Semantic Versioning 2.0.0 version, at most 64 bytes.
    #[schemars(title = "SemverType")]
    Semver,
    /// A string the whole of which matches `pattern` (anchored with `^` and `$`), at most
    /// `max_length` (at most 128) bytes.
    #[schemars(title = "PatternType")]
    Pattern {
        /// A regular expression, as the Rust `regex` crate reads it.
        pattern: String,
        /// The longest string accepted, in bytes.
        max_length: u32,
    },
}

/// Action a gate request asks about (§6): `call_tool`, `request_credential`, or
/// `mint_credential` (delegating authority by minting a derived credential, §6.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum GateAction {
    CallTool,
    RequestCredential,
    MintCredential,
}

/// One argument of a gated action, with its label (§6.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Argument {
    /// Reference to the argument's value: `sha256:` and the lowercase hex SHA-256 of its RFC 8785
    /// canonical JSON. Endorsements and bindings bind to this reference (§5.3, §5.5).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    /// The value itself, as JSON, when the adapter has it. The kernel derives the reference from
    /// it (and refuses a `value` that disagrees), checks it against the sink's type, and never
    /// records it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<serde_json::Value>,
    /// Label of the value.
    pub label: Label,
}

/// A request to the gate, shaped like an AuthZEN evaluation (§6.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GateRequest {
    /// Node attempting the action.
    pub subject: NodeId,
    /// The action.
    pub action: GateAction,
    /// The sink acted on.
    pub resource: NodeId,
    /// Arguments, keyed by name.
    #[serde(default)]
    pub arguments: BTreeMap<String, Argument>,
    /// For `mint_credential`: the node that receives the derived credential (§6.4).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recipient: Option<NodeId>,
}

/// An exposed node and when exposure first reached it in its current episode.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ExposedNode {
    /// The node.
    pub node: NodeId,
    /// Causal time of the earliest exposure.
    pub since: Hlc,
    /// Current compartment.
    pub compartment: Seiqr,
}

/// Facts a provenance token carries, after verification (§5.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TokenFacts {
    /// Token public key, in hex, of the kernel that minted the token.
    pub issuer: String,
    /// Node the labeled data came from.
    pub subject: NodeId,
    /// The issuer's causal time when it minted the token.
    pub hlc: Hlc,
    /// The label: restrictive facts from every block, endorsements only from trusted kernels.
    pub label: Label,
    /// Revocation identifiers, one per block, in hex.
    pub revocation_ids: Vec<String>,
}

/// An actor claim as RFC 8693 defines it (§5.5): `sub` names an actor and `act` the actor before
/// it. The outermost claim is the current actor; nested ones are the history of the delegation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ActorClaim {
    /// The actor.
    pub sub: NodeId,
    /// The actor that delegated to it, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub act: Option<Box<ActorClaim>>,
}

/// A binding as a principal asks for it (§5.5): the values themselves, which the kernel turns into
/// references.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BindingRequest {
    /// `call_tool`, `request_credential`, `mint_credential`, or `*` for all three.
    pub action: String,
    /// A node identifier, or a prefix followed by `*`, as in a grant.
    pub resource: String,
    /// The argument it binds.
    pub argument: String,
    /// The values, as JSON; at least one.
    pub values: Vec<serde_json::Value>,
}

/// One hop of a delegation chain, co-signed by the kernel that saw it happen (§5.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DelegationHop {
    /// The actor that handed its authority on.
    pub delegator: NodeId,
    /// The actor that received it.
    pub actor: NodeId,
    /// The co-signing kernel's causal time at the hop.
    pub hlc: Hlc,
    /// The delegator's compartment at the hop, as the co-signing kernel knew it.
    pub compartment: Seiqr,
    /// Token public key, in hex, of the kernel that co-signed the hop.
    pub signer: String,
}

/// Facts a delegation token carries, after verification (§5.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DelegationFacts {
    /// Token public key, in hex, of the kernel that minted the token.
    pub issuer: String,
    /// The principal on whose behalf every actor acts: RFC 8693's `sub`.
    pub principal: NodeId,
    /// The current actor, the only one whose authority a decision uses.
    pub actor: NodeId,
    /// Every actor, from the one the principal delegated to through the current one.
    pub chain: Vec<NodeId>,
    /// The hops after the first actor, in order.
    pub hops: Vec<DelegationHop>,
    /// The authority left after every hop narrowed it.
    pub grants: Vec<Grant>,
    /// The principal's bindings that the remaining grants still cover.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bindings: Vec<Binding>,
    /// The minting kernel's causal time.
    pub issued: Hlc,
    /// When the delegation expires, in milliseconds since the Unix epoch: the earliest expiry any
    /// block set.
    pub expires_ms: u64,
    /// How many more times the current actor may hand the authority on.
    pub depth_left: u32,
    /// Whether any delegator in the chain was exposed, infected or quarantined when it delegated.
    pub exposed: bool,
    /// Revocation identifiers, one per block, in hex.
    pub revocation_ids: Vec<String>,
    /// The chain as an RFC 8693 `act` claim, the current actor outermost.
    pub act: ActorClaim,
}

/// Static facts about a kernel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct KernelInfo {
    /// The kernel's identity.
    pub kernel: NodeId,
    /// Episode of the events it emits.
    pub episode: String,
    /// Semantics version it implements.
    pub spec: SpecVersion,
    /// Version of the kernel library.
    pub version: String,
    /// Hash of the policy in force: the Cedar policies and every sink profile (§10.3).
    pub policy_hash: String,
    /// Identifier of the checkpoint signing key.
    pub checkpoint_key_id: String,
    /// Checkpoint public key, in hex.
    pub checkpoint_key: String,
    /// Token public key, in hex.
    pub token_key: String,
}

/// Machine-readable category of an API error.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum ErrorCode {
    InvalidRequest,
    UnknownNode,
    InvalidTransition,
    Policy,
    Crypto,
}

/// A request to the kernel. The `op` field selects the operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum ApiRequest {
    /// Add a node to the contact graph (§2.1).
    #[schemars(title = "RegisterNodeOp")]
    RegisterNode {
        /// The node.
        node: NodeId,
        /// Its kind.
        kind: NodeKind,
        /// Sensitivity, for credentials and sinks.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sensitivity: Option<Sensitivity>,
        /// Relative cost of quarantining the node (§7.1).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        criticality: Option<u32>,
    },
    /// Declare or replace a sink's profile (§6.1).
    #[schemars(title = "RegisterSinkOp")]
    RegisterSink {
        /// The profile.
        profile: SinkProfile,
    },
    /// Record that labeled data flowed along an edge (§2.2).
    #[schemars(title = "RecordEdgeOp")]
    RecordEdge {
        /// Source node.
        from: NodeId,
        /// Destination node.
        to: NodeId,
        /// Kind of flow.
        kind: EdgeKind,
        /// Label of the data.
        label: Label,
    },
    /// Ask the gate whether an action may proceed (§6).
    #[schemars(title = "DecideOp")]
    Decide {
        /// The request.
        request: GateRequest,
    },
    /// What the gate would decide on a request, without recording a decision, changing any
    /// compartment or advancing the clock (§6). Callers use it to ask a human for an approval
    /// before submitting an action.
    #[schemars(title = "EvaluateOp")]
    Evaluate {
        /// The request.
        request: GateRequest,
    },
    /// Record an endorsement produced by a deterministic validator or a bound approval (§5.3).
    #[schemars(title = "EndorseOp")]
    Endorse {
        /// Reference to the endorsed value.
        value: String,
        /// The endorsement.
        endorsement: Endorsement,
        /// Principal who approved it, when a human was involved.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        approved_by: Option<NodeId>,
    },
    /// Record a containment action reported by an actuator (§7).
    #[schemars(title = "ContainOp")]
    Contain {
        /// Node contained.
        target: NodeId,
        /// Rung applied.
        rung: Rung,
        /// Actuator that applied it.
        actuator: String,
        /// Reported outcome.
        outcome: Outcome,
        /// Actuator-specific detail.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        detail: Option<String>,
    },
    /// Release a quarantined node (§9).
    #[schemars(title = "ReleaseOp")]
    Release {
        /// The node.
        node: NodeId,
        /// Release criteria that were met.
        criteria: Vec<String>,
        /// Principal who approved the release.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        approved_by: Option<NodeId>,
    },
    /// A node's compartment (§4).
    #[schemars(title = "CompartmentOp")]
    Compartment {
        /// The node.
        node: NodeId,
    },
    /// Every exposed node, in order of exposure.
    #[schemars(title = "ExposureOp")]
    Exposure,
    /// The subset of `tools` the subject may see (§6.3).
    #[schemars(title = "VisibleToolsOp")]
    VisibleTools {
        /// The subject.
        subject: NodeId,
        /// Candidate tools.
        tools: Vec<NodeId>,
    },
    /// A credential and everything derived from it, parents first (§8.1).
    #[schemars(title = "DerivationClosureOp")]
    DerivationClosure {
        /// The credential or grant.
        credential: NodeId,
    },
    /// Request revocation of a credential and everything derived from it, parents first (§8),
    /// on an operator's or a broker's behalf. Members already requested are skipped.
    #[schemars(title = "RevokeOp")]
    Revoke {
        /// The credential or grant.
        credential: NodeId,
        /// Secret backend that will perform the revocation, e.g. `openbao` or `github-app`.
        backend: String,
    },
    /// Record a probe of a revoked credential (§8.3).
    #[schemars(title = "RecordProbeOp")]
    RecordProbe {
        /// The credential probed; its revocation must have been requested.
        credential: NodeId,
        /// Probe performed, e.g. `GET https://api.github.com/installation/repositories`.
        probe: String,
        /// Observed result, e.g. `401`.
        observed: String,
        /// Whether the observation proves the credential no longer works.
        verified: bool,
        /// Whether the observation shows it still works. Not both.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        live: bool,
        /// When its issuer said it expires, in milliseconds since the Unix epoch, if it does.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expires_ms: Option<u64>,
    },
    /// Record that work on a revocation ended without proof (§8.3).
    #[schemars(title = "CloseRevocationOp")]
    CloseRevocation {
        /// The credential; its revocation must have been requested.
        credential: NodeId,
        /// Why nothing more can be done.
        outcome: Unproven,
        /// When its issuer said it expires, in milliseconds since the Unix epoch, if it does.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expires_ms: Option<u64>,
        /// What was and was not established, for a person.
        detail: String,
    },
    /// Sign a checkpoint over the log so far (§10.2).
    #[schemars(title = "CheckpointOp")]
    Checkpoint,
    /// Log entries with a sequence number greater than `after` (§10.1).
    #[schemars(title = "LogOp")]
    Log {
        /// Return entries after this sequence number; 0 returns the whole log.
        #[serde(default)]
        after: u64,
    },
    /// Verify a hash chain and, optionally, a checkpoint over it (§10).
    #[schemars(title = "VerifyLogOp")]
    VerifyLog {
        /// Entries, in order, starting at sequence number 1.
        entries: Vec<LogEntry>,
        /// Checkpoint to verify against the entries.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        checkpoint: Option<Checkpoint>,
        /// Checkpoint public key, in hex. Defaults to this kernel's own key.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        public_key: Option<String>,
    },
    /// Check whether replacing the extra policies with `policies` would only narrow what is
    /// permitted (§6.6).
    #[schemars(title = "CheckPoliciesOp")]
    CheckPolicies {
        /// Proposed extra Cedar policies.
        policies: String,
    },
    /// Mint a provenance token for data leaving this kernel (§5.4).
    #[schemars(title = "MintTokenOp")]
    MintToken {
        /// Node the data comes from.
        subject: NodeId,
        /// Label of the data.
        label: Label,
    },
    /// Verify a provenance token and return the facts it carries (§5.4).
    #[schemars(title = "VerifyTokenOp")]
    VerifyToken {
        /// The token, as base64url.
        token: String,
    },
    /// Delegate a principal's authority to an agent, and mint the delegation token that carries
    /// it (§5.5). Records a `delegates` edge from the principal.
    #[schemars(title = "MintDelegationOp")]
    MintDelegation {
        /// The principal delegating its authority.
        principal: NodeId,
        /// The agent receiving it.
        actor: NodeId,
        /// What the agent may do; at least one grant.
        grants: Vec<Grant>,
        /// Authority-bearing arguments the principal binds to exact values, within the grants
        /// (§5.5). Only the principal binds: a later hop cannot add a binding.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        bindings: Vec<BindingRequest>,
        /// How long the delegation lasts, in milliseconds.
        ttl_ms: u64,
        /// How many times the authority may be handed on after this.
        max_depth: u32,
    },
    /// Hand the authority a delegation token carries on to another agent, optionally narrowing it
    /// (§5.5). The token's current actor is the delegator. Records a `delegates` edge and appends
    /// a hop co-signed with the delegator's compartment.
    #[schemars(title = "DelegateOp")]
    Delegate {
        /// The delegator's token.
        token: String,
        /// The agent receiving the authority.
        to: NodeId,
        /// Narrower grants. Empty keeps the delegator's authority as it is.
        #[serde(default)]
        grants: Vec<Grant>,
        /// A shorter lifetime, in milliseconds.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ttl_ms: Option<u64>,
        /// A lower limit on further delegation.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_depth: Option<u32>,
    },
    /// Verify a delegation token and return the facts it carries (§5.5).
    #[schemars(title = "VerifyDelegationOp")]
    VerifyDelegation {
        /// The token, as base64url.
        token: String,
    },
    /// Accept a delegation token from another kernel (§5.5): record the `delegates` edge into the
    /// current actor, carrying the exposure the chain reports, and bound the actor's authority by
    /// the token.
    #[schemars(title = "AcceptDelegationOp")]
    AcceptDelegation {
        /// The token, as base64url.
        token: String,
    },
    /// Revoke a delegation block (§8.4): every token that contains it is refused from now on.
    #[schemars(title = "RevokeDelegationOp")]
    RevokeDelegation {
        /// The block's revocation identifier, in hex.
        revocation_id: String,
        /// Why it is revoked.
        reason: String,
    },
    /// Static facts about this kernel.
    #[schemars(title = "InfoOp")]
    Info,
}

/// A response from the kernel. The `result` field says which kind it is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "result", rename_all = "snake_case", deny_unknown_fields)]
pub enum ApiResponse {
    /// Events the operation emitted, in order.
    #[schemars(title = "EventsResult")]
    Events {
        /// The events.
        events: Vec<Event>,
    },
    /// The gate's decision, with the events it emitted.
    #[schemars(title = "DecisionResult")]
    Decision {
        /// The verdict.
        verdict: Verdict,
        /// Identifiers of the policies that determined the verdict.
        policy: String,
        /// Reason codes, such as `fence` or `untrusted_authority:recipient`.
        reasons: Vec<String>,
        /// The decision event and any state change it caused.
        events: Vec<Event>,
    },
    /// What the gate would decide. Nothing was recorded.
    #[schemars(title = "EvaluationResult")]
    Evaluation {
        /// The verdict.
        verdict: Verdict,
        /// Identifiers of the policies that determined the verdict.
        policy: String,
        /// Reason codes, as in a decision.
        reasons: Vec<String>,
    },
    /// The hash of the policy now in force.
    #[schemars(title = "PolicyHashResult")]
    PolicyHash {
        /// The hash, in hex.
        policy_hash: String,
    },
    /// A node's compartment.
    #[schemars(title = "CompartmentResult")]
    Compartment {
        /// The node.
        node: NodeId,
        /// Its compartment.
        compartment: Seiqr,
    },
    /// Exposed nodes, in order of exposure.
    #[schemars(title = "ExposureResult")]
    Exposure {
        /// The nodes.
        exposed: Vec<ExposedNode>,
    },
    /// Tools the subject may see.
    #[schemars(title = "ToolsResult")]
    Tools {
        /// The visible tools, in the order given.
        visible: Vec<NodeId>,
    },
    /// A derivation closure, parents first.
    #[schemars(title = "ClosureResult")]
    Closure {
        /// The credentials.
        credentials: Vec<NodeId>,
    },
    /// A signed checkpoint.
    #[schemars(title = "CheckpointResult")]
    Checkpoint {
        /// The checkpoint.
        checkpoint: Checkpoint,
    },
    /// Log entries.
    #[schemars(title = "LogResult")]
    Log {
        /// The entries, in order.
        entries: Vec<LogEntry>,
    },
    /// The outcome of verifying a log.
    #[schemars(title = "VerificationResult")]
    Verification {
        /// Whether the chain, and the checkpoint if given, are valid.
        valid: bool,
        /// What failed, if anything.
        problems: Vec<String>,
    },
    /// The outcome of a narrowing check.
    #[schemars(title = "NarrowingResult")]
    Narrowing {
        /// Whether the proposed policies permit nothing the current ones forbid.
        narrows: bool,
        /// Examples of requests the proposed policies would newly permit.
        widened: Vec<String>,
    },
    /// A minted provenance token.
    #[schemars(title = "TokenResult")]
    Token {
        /// The token, as base64url.
        token: String,
    },
    /// The facts a verified token carries.
    #[schemars(title = "TokenFactsResult")]
    TokenFacts {
        /// The facts.
        facts: TokenFacts,
    },
    /// A delegation token, the facts it carries, and the events that recorded it.
    #[schemars(title = "DelegationResult")]
    Delegation {
        /// The token, as base64url.
        token: String,
        /// The facts it carries.
        facts: DelegationFacts,
        /// The events the delegation emitted.
        events: Vec<Event>,
    },
    /// The facts a verified delegation token carries.
    #[schemars(title = "DelegationFactsResult")]
    DelegationFacts {
        /// The facts.
        facts: DelegationFacts,
    },
    /// Static facts about the kernel.
    #[schemars(title = "InfoResult")]
    Info {
        /// The facts.
        info: KernelInfo,
    },
    /// The request failed; the kernel's state is unchanged.
    #[schemars(title = "ErrorResult")]
    Error {
        /// Category of the error.
        code: ErrorCode,
        /// Human-readable detail.
        message: String,
    },
}
