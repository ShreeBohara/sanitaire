//! The kernel: state, operations, and the JSON API every binding exposes.

use std::{
    cell::LazyCell,
    collections::{BTreeMap, BTreeSet},
};

use ed25519_dalek::SigningKey;
use sanitaire_schema::{
    ApiRequest, ApiResponse, Argument, Binding, BindingRequest, Checkpoint, Confidentiality,
    DelegationFacts, EdgeKind, Endorsement, ErrorCode, Event, EventBody, EventId, ExposedNode,
    GateAction, GateRequest, Grant, Hlc, Integrity, KernelConfig, KernelInfo, Label, LogEntry,
    NodeId, NodeKind, Outcome, Rung, Seiqr, Sensitivity, SinkProfile, SpecVersion, TokenFacts,
    Unproven, ValueType, Verdict,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    KernelError,
    clock::HybridClock,
    delegation::{self, Trust},
    evidence::{self, EvidenceLog},
    gate::{self, Facts, PolicyEngine, SinkType},
    graph::{Graph, Ix},
    label::{self, Endorsements, Standing},
    spiffe, token, value,
};

/// Backend recorded on revocations the kernel requests before a broker is attached (Phase 4).
const UNASSIGNED_BACKEND: &str = "unassigned";

/// The gate's decision on one request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ruling {
    /// The verdict.
    pub verdict: Verdict,
    /// Policies that determined it.
    pub policy: String,
    /// Reason codes.
    pub reasons: Vec<String>,
    /// The decision event and any state change it caused.
    pub events: Vec<Event>,
}

/// What the gate would decide on a request, computed without recording anything.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Evaluation {
    /// The verdict.
    pub verdict: Verdict,
    /// Policies that determined it.
    pub policy: String,
    /// Reason codes, as [`Ruling::reasons`].
    pub reasons: Vec<String>,
}

/// The authority delegated to an agent (§5.5): the grants of its latest delegation, and the values
/// its principal bound arguments to, until it expires or any block of its token is revoked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Authority {
    /// The principal it comes from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    principal: Option<NodeId>,
    grants: Vec<Grant>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    bindings: Vec<Binding>,
    expires_ms: u64,
    revocation_ids: Vec<String>,
}

/// How an untrusted authority-bearing argument came to stand for its sink anyway.
#[derive(Debug, Clone)]
enum Acceptance {
    /// Its value is of the type the sink declares for it (§5.3).
    Typed(ValueType),
    /// The subject's principal bound it to this value (§5.5).
    Bound,
}

/// Everything [`Kernel::decide`] needs, computed by the pure part of the gate.
struct Assessment {
    subject: Ix,
    subject_compartment: Seiqr,
    facts: Facts,
    verdict: Verdict,
    policies: Vec<String>,
    reasons: Vec<String>,
    /// Arguments accepted by type or binding: name, value reference, how.
    accepted: Vec<(String, String, Acceptance)>,
}

/// What a record of a revocation says besides what a probe saw. All in milliseconds since the Unix
/// epoch.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Times {
    /// When the credential's issuer said it expires, if it does.
    pub expires_ms: Option<u64>,
    /// When its revocation was first asked for, if the log took the request only later.
    pub asked_ms: Option<u64>,
}

/// A provenance kernel. See the [crate documentation](crate).
///
/// Every mutating operation validates its input before changing anything, so a failed operation
/// leaves the kernel exactly as it was. Every change is recorded as an event in the evidence log.
#[derive(Debug)]
pub struct Kernel {
    kernel: NodeId,
    episode: String,
    clock: HybridClock,
    checkpoint_key: SigningKey,
    /// Authenticates snapshots.
    snapshot_key: [u8; 32],
    token_key: biscuit_auth::KeyPair,
    trusted_kernels: Vec<biscuit_auth::PublicKey>,
    /// Keys allowed to co-sign delegation hops for each SPIFFE trust domain (§5.5).
    trust_domains: BTreeMap<String, Vec<biscuit_auth::PublicKey>>,
    /// Derives the key pair that signs each delegation block's successor, so tokens are
    /// reproducible from the key seed.
    delegation_seed: [u8; 32],
    graph: Graph,
    sinks: BTreeMap<NodeId, SinkProfile>,
    policy: PolicyEngine,
    endorsements: Endorsements,
    /// Credentials each node obtained through an allowed `request_credential`.
    holdings: BTreeMap<NodeId, BTreeSet<NodeId>>,
    /// Credentials whose revocation the kernel has requested.
    revoked: BTreeSet<NodeId>,
    /// Authority delegated to each agent (§5.5).
    authority: BTreeMap<NodeId, Authority>,
    /// Delegation blocks revoked here, by revocation identifier (§8.4).
    revoked_delegations: BTreeSet<String>,
    log: EvidenceLog,
}

impl Kernel {
    /// A kernel configured by `config`.
    ///
    /// # Errors
    /// Fails if the identity or episode is empty, the key seed or a trusted key is malformed, or
    /// the extra policies do not validate.
    pub fn new(config: KernelConfig) -> Result<Self, KernelError> {
        Self::build(config, None)
    }

    /// This build's name: the crate version and a hash of the kernel's sources and policies.
    /// Snapshots and policy keys carry it, so another build never trusts them.
    pub const BUILD: &'static str = env!("SANITAIRE_KERNEL_BUILD");

    /// A key naming this build's validation of `policies`, for callers that store it after one
    /// build validated them and pass it to [`KernelBuilder::validated_policies`] later.
    #[must_use]
    pub fn policy_key(policies: &str) -> String {
        evidence::sha256_hex(format!("{}\n{policies}", Self::BUILD).as_bytes())
    }

    fn build(config: KernelConfig, validated: Option<&str>) -> Result<Self, KernelError> {
        if config.kernel.0.is_empty() || config.episode.is_empty() {
            return Err(KernelError::InvalidRequest(
                "kernel and episode must not be empty".to_owned(),
            ));
        }
        let master: [u8; 32] = match &config.key_seed {
            Some(seed) => hex::decode(seed)
                .ok()
                .and_then(|bytes| bytes.try_into().ok())
                .ok_or_else(|| {
                    KernelError::Crypto("key_seed must be 32 bytes of hex".to_owned())
                })?,
            None => {
                let mut seed = [0; 32];
                getrandom::getrandom(&mut seed)
                    .map_err(|error| KernelError::Crypto(error.to_string()))?;
                seed
            }
        };
        let trusted_kernels = config
            .trusted_kernels
            .iter()
            .map(|key| token::parse_public_key(key))
            .collect::<Result<Vec<_>, _>>()?;
        let mut trust_domains = BTreeMap::new();
        for (domain, keys) in &config.trust_domains {
            let probe = format!("spiffe://{domain}");
            if !matches!(spiffe::parse(&probe), Ok(Some(id)) if id.path.is_empty()) {
                return Err(KernelError::InvalidRequest(format!(
                    "{domain} is not a SPIFFE trust domain"
                )));
            }
            let keys = keys
                .iter()
                .map(|key| token::parse_public_key(key))
                .collect::<Result<Vec<_>, _>>()?;
            trust_domains.insert(domain.clone(), keys);
        }
        let policy = if validated == Some(Self::policy_key(&config.policies).as_str()) {
            PolicyEngine::unvalidated(&config.policies)?
        } else {
            PolicyEngine::new(&config.policies)?
        };
        Ok(Self {
            clock: HybridClock::new(config.kernel.0.clone(), &config.clock),
            checkpoint_key: evidence::checkpoint_key(&master),
            snapshot_key: evidence::derive_seed(&master, "snapshot"),
            token_key: token::keypair_from_seed(&evidence::derive_seed(&master, "token"))?,
            trusted_kernels,
            trust_domains,
            delegation_seed: evidence::derive_seed(&master, "delegation"),
            graph: Graph::new(),
            sinks: BTreeMap::new(),
            policy,
            endorsements: Endorsements::default(),
            holdings: BTreeMap::new(),
            revoked: BTreeSet::new(),
            authority: BTreeMap::new(),
            revoked_delegations: BTreeSet::new(),
            log: EvidenceLog::default(),
            kernel: config.kernel,
            episode: config.episode,
        })
    }

    /// A kernel configured by a JSON [`KernelConfig`].
    ///
    /// # Errors
    /// Fails if the JSON is malformed or [`Kernel::new`] fails.
    pub fn from_json(config: &str) -> Result<Self, KernelError> {
        Self::new(serde_json::from_str(config)?)
    }

    /// Rebuilds a kernel from its own evidence log, so a process can stop and a later one can
    /// carry on where it left off. The log is the state: replaying its events restores the
    /// contact graph, compartments, endorsements, held credentials and requested revocations, and
    /// new entries continue the same hash chain.
    ///
    /// Sink profiles are configuration, not events, so the caller registers them again. The clock
    /// resumes after the last logged timestamp even if the wall clock has stepped backwards.
    ///
    /// # Errors
    /// Fails if the chain does not verify, an event was emitted by another kernel or episode,
    /// timestamps do not increase, or an event contradicts the state the earlier events produce
    /// (for example a transition whose `from` is not the node's compartment). A log that fails to
    /// resume must be treated as tampered with.
    pub fn resume(config: KernelConfig, entries: Vec<LogEntry>) -> Result<Self, KernelError> {
        KernelBuilder::new(config).resume(entries)
    }

    /// Like [`Kernel::resume`], but checks only the log's sequence numbers and hash links, not
    /// each entry's hash ([`evidence::verify_links`]). Replay still rejects a history that
    /// contradicts itself. For a log the caller keeps where only it can write and verifies fully
    /// elsewhere: recomputing every hash dominates the cost of resuming a long log.
    ///
    /// # Errors
    /// As [`Kernel::resume`], except that an entry edited in place without breaking the links and
    /// without contradicting the rest of the history is not detected.
    pub fn resume_trusted(
        config: KernelConfig,
        entries: Vec<LogEntry>,
    ) -> Result<Self, KernelError> {
        KernelBuilder::new(config).resume_trusted(entries)
    }

    fn resume_checked(
        mut kernel: Self,
        entries: Vec<LogEntry>,
        problems: &[String],
    ) -> Result<Self, KernelError> {
        if !problems.is_empty() {
            return Err(KernelError::InvalidRequest(format!(
                "the log does not verify: {}",
                problems.join("; ")
            )));
        }
        if let Some(last) = kernel.replay_entries(&entries, None)? {
            kernel.clock.advance_past(&last);
        }
        kernel.check_consistency()?;
        kernel.log = EvidenceLog::continuing(entries);
        Ok(kernel)
    }

    /// Checks that this kernel, in this episode, emitted `entry`.
    fn check_entry(&self, entry: &LogEntry) -> Result<(), KernelError> {
        let event = &entry.event;
        if event.actor != self.kernel
            || event.episode != self.episode
            || event.id.0 != format!("{}@{}", entry.seq, self.kernel.0)
            || event.hlc.node != self.kernel.0
        {
            return Err(KernelError::InvalidRequest(format!(
                "entry {} was not emitted by this kernel and episode",
                entry.seq
            )));
        }
        Ok(())
    }

    /// Replays `entries`, the first of which follows an entry stamped `last`. Returns the last
    /// timestamp.
    fn replay_entries(
        &mut self,
        entries: &[LogEntry],
        mut last: Option<Hlc>,
    ) -> Result<Option<Hlc>, KernelError> {
        for entry in entries {
            self.check_entry(entry)?;
            if last.as_ref().is_some_and(|last| *last >= entry.event.hlc) {
                return Err(KernelError::InvalidRequest(format!(
                    "entry {}: timestamps do not increase",
                    entry.seq
                )));
            }
            last = Some(entry.event.hlc.clone());
            self.replay(&entry.event).map_err(|error| {
                KernelError::InvalidRequest(format!("entry {}: {error}", entry.seq))
            })?;
        }
        Ok(last)
    }

    /// A kernel moves every node that exposure reaches into `exposed` (T1) in the same operation,
    /// so in a history it wrote no node is exposed in its current epoch while clean. A log whose
    /// transition was removed and whose hashes were recomputed fails here.
    fn check_consistency(&self) -> Result<(), KernelError> {
        for (_, node) in self.graph.nodes() {
            if node.exposed_since().is_some()
                && matches!(node.compartment, Seiqr::Susceptible | Seiqr::Recovered)
            {
                return Err(KernelError::InvalidRequest(format!(
                    "{} was exposed, but the log never moves it out of {:?}",
                    node.id.0, node.compartment
                )));
            }
        }
        Ok(())
    }

    /// The state after the log's latest entry, for a later process to resume from with
    /// [`KernelBuilder::resume_from_snapshot`] instead of replaying the whole log.
    ///
    /// # Errors
    /// Fails if the log is empty.
    pub fn snapshot(&self) -> Result<Snapshot, KernelError> {
        let Some(head) = self.log.head() else {
            return Err(KernelError::InvalidRequest("the log is empty".to_owned()));
        };
        let state = SnapshotStateRef {
            graph: &self.graph,
            endorsements: &self.endorsements,
            holdings: &self.holdings,
            revoked: &self.revoked,
            authority: &self.authority,
            revoked_delegations: &self.revoked_delegations,
        };
        let mut snapshot = Snapshot {
            format: SNAPSHOT_FORMAT,
            build: Self::BUILD.to_owned(),
            kernel: self.kernel.clone(),
            episode: self.episode.clone(),
            seq: head.seq,
            entry_hash: head.entry_hash.clone(),
            state: serde_json::to_value(&state)?,
            mac: String::new(),
        };
        snapshot.mac = snapshot.mac_under(&self.snapshot_key)?;
        Ok(snapshot)
    }

    /// Applies one logged event's effect on state, without emitting anything.
    fn replay(&mut self, event: &Event) -> Result<(), KernelError> {
        match &event.body {
            EventBody::NodeRegistered {
                node,
                kind,
                sensitivity,
                criticality,
            } => {
                self.graph
                    .add_node(node.clone(), *kind, *sensitivity, *criticality)?;
            }
            EventBody::EdgeRecorded {
                from,
                to,
                kind,
                label,
            } => {
                let (from, to) = (self.graph.require(from)?, self.graph.require(to)?);
                // Compartments change only through the `state_changed` events that follow.
                self.graph.insert_edge(
                    from,
                    to,
                    *kind,
                    label.integrity == Integrity::Untrusted,
                    event.hlc.clone(),
                    event.id.clone(),
                );
            }
            EventBody::StateChanged { node, from, to, .. } => {
                let ix = self.graph.require(node)?;
                let actual = self.graph.node(ix).compartment;
                if actual != *from {
                    return Err(KernelError::InvalidTransition(format!(
                        "{} moves from {from:?}, but replay has it {actual:?}",
                        node.0
                    )));
                }
                self.graph.set_compartment(ix, *to);
            }
            EventBody::Decision {
                subject,
                action,
                resource,
                verdict,
                ..
            } => {
                if *verdict == Verdict::Allow
                    && action == action_name(GateAction::RequestCredential)
                    && let Some(resource) = resource
                {
                    self.holdings
                        .entry(subject.clone())
                        .or_default()
                        .insert(resource.clone());
                }
            }
            EventBody::EndorsementGranted {
                value, endorsement, ..
            } => self.endorsements.record(value, endorsement, &event.hlc),
            EventBody::RevocationRequested { credential, .. } => {
                self.revoked.insert(credential.clone());
            }
            EventBody::Released { node, .. } => {
                let ix = self.graph.require(node)?;
                self.graph.start_epoch(ix, event.hlc.clone())?;
                self.holdings.remove(node);
            }
            EventBody::RevocationProbed { credential, .. } => {
                if !self.revoked.contains(credential) {
                    return Err(KernelError::InvalidRequest(format!(
                        "{} is probed, but its revocation was never requested",
                        credential.0
                    )));
                }
            }
            EventBody::RevocationClosed { credential, .. } => {
                if !self.revoked.contains(credential) {
                    return Err(KernelError::InvalidRequest(format!(
                        "{}'s revocation is closed, but was never requested",
                        credential.0
                    )));
                }
            }
            EventBody::ContainmentAction { .. } => {}
            EventBody::Delegated {
                principal,
                actor,
                grants,
                bindings,
                expires_ms,
                revocation_ids,
                ..
            } => {
                self.graph.require(actor)?;
                self.authority.insert(
                    actor.clone(),
                    Authority {
                        principal: Some(principal.clone()),
                        grants: grants.clone(),
                        bindings: bindings.clone(),
                        expires_ms: *expires_ms,
                        revocation_ids: revocation_ids.clone(),
                    },
                );
            }
            EventBody::DelegationRevoked { revocation_id, .. } => {
                self.revoked_delegations.insert(revocation_id.clone());
            }
        }
        Ok(())
    }

    /// Handles a request. Never panics: failures come back as [`ApiResponse::Error`].
    pub fn handle(&mut self, request: ApiRequest) -> ApiResponse {
        self.dispatch(request).unwrap_or_else(ApiResponse::from)
    }

    /// Handles a JSON request and returns a JSON response, the whole binding surface.
    pub fn handle_json(&mut self, request: &str) -> String {
        let response = match serde_json::from_str::<ApiRequest>(request) {
            Ok(request) => self.handle(request),
            Err(error) => ApiResponse::Error {
                code: ErrorCode::InvalidRequest,
                message: error.to_string(),
            },
        };
        serde_json::to_string(&response).unwrap_or_else(|_| {
            r#"{"result":"error","code":"invalid_request","message":"unserializable response"}"#
                .to_owned()
        })
    }

    fn dispatch(&mut self, request: ApiRequest) -> Result<ApiResponse, KernelError> {
        let events = |events| ApiResponse::Events { events };
        Ok(match request {
            ApiRequest::RegisterNode {
                node,
                kind,
                sensitivity,
                criticality,
            } => events(self.register_node(node, kind, sensitivity, criticality)?),
            ApiRequest::RegisterSink { profile } => ApiResponse::PolicyHash {
                policy_hash: self.register_sink(profile)?,
            },
            ApiRequest::RecordEdge {
                from,
                to,
                kind,
                label,
            } => events(self.record_edge(&from, &to, kind, label)?),
            ApiRequest::Decide { request } => {
                let Ruling {
                    verdict,
                    policy,
                    reasons,
                    events,
                } = self.decide(&request)?;
                ApiResponse::Decision {
                    verdict,
                    policy,
                    reasons,
                    events,
                }
            }
            ApiRequest::Evaluate { request } => {
                let Evaluation {
                    verdict,
                    policy,
                    reasons,
                } = self.evaluate(&request)?;
                ApiResponse::Evaluation {
                    verdict,
                    policy,
                    reasons,
                }
            }
            ApiRequest::Endorse {
                value,
                endorsement,
                approved_by,
            } => events(self.endorse(value, endorsement, approved_by)?),
            ApiRequest::Contain {
                target,
                rung,
                actuator,
                outcome,
                detail,
            } => events(self.contain(&target, rung, actuator, outcome, detail)?),
            ApiRequest::Release {
                node,
                criteria,
                approved_by,
            } => events(self.release(&node, criteria, approved_by)?),
            ApiRequest::Compartment { node } => ApiResponse::Compartment {
                compartment: self.compartment(&node)?,
                node,
            },
            ApiRequest::Exposure => ApiResponse::Exposure {
                exposed: self.exposure(),
            },
            ApiRequest::VisibleTools { subject, tools } => ApiResponse::Tools {
                visible: self.visible_tools(&subject, &tools)?,
            },
            ApiRequest::DerivationClosure { credential } => ApiResponse::Closure {
                credentials: self.derivation_closure(&credential)?,
            },
            ApiRequest::Revoke {
                credential,
                backend,
            } => events(self.revoke(&credential, backend)?),
            ApiRequest::RecordProbe {
                credential,
                probe,
                observed,
                verified,
                live,
                expires_ms,
            } => events(self.record_probe(
                &credential,
                probe,
                observed,
                verified,
                live,
                Times {
                    expires_ms,
                    asked_ms: None,
                },
            )?),
            ApiRequest::CloseRevocation {
                credential,
                outcome,
                expires_ms,
                detail,
            } => events(self.close_revocation(
                &credential,
                outcome,
                Times {
                    expires_ms,
                    asked_ms: None,
                },
                detail,
            )?),
            ApiRequest::Checkpoint => ApiResponse::Checkpoint {
                checkpoint: self.checkpoint()?,
            },
            ApiRequest::Log { after } => ApiResponse::Log {
                entries: self
                    .log
                    .entries()
                    .iter()
                    .filter(|entry| entry.seq > after)
                    .cloned()
                    .collect(),
            },
            ApiRequest::VerifyLog {
                entries,
                checkpoint,
                public_key,
            } => {
                let problems =
                    self.verify_log(&entries, checkpoint.as_ref(), public_key.as_deref())?;
                ApiResponse::Verification {
                    valid: problems.is_empty(),
                    problems,
                }
            }
            ApiRequest::CheckPolicies { policies } => {
                let widened = self.check_policies(&policies)?;
                ApiResponse::Narrowing {
                    narrows: widened.is_empty(),
                    widened,
                }
            }
            ApiRequest::MintToken { subject, label } => ApiResponse::Token {
                token: self.mint_token(&subject, &label)?,
            },
            ApiRequest::VerifyToken { token } => ApiResponse::TokenFacts {
                facts: self.verify_token(&token)?,
            },
            ApiRequest::MintDelegation {
                principal,
                actor,
                grants,
                bindings,
                ttl_ms,
                max_depth,
            } => {
                let (token, facts, events) =
                    self.mint_delegation(&principal, &actor, grants, &bindings, ttl_ms, max_depth)?;
                ApiResponse::Delegation {
                    token,
                    facts,
                    events,
                }
            }
            ApiRequest::Delegate {
                token,
                to,
                grants,
                ttl_ms,
                max_depth,
            } => {
                let (token, facts, events) =
                    self.delegate(&token, &to, &grants, ttl_ms, max_depth)?;
                ApiResponse::Delegation {
                    token,
                    facts,
                    events,
                }
            }
            ApiRequest::VerifyDelegation { token } => ApiResponse::DelegationFacts {
                facts: self.verify_delegation(&token)?,
            },
            ApiRequest::AcceptDelegation { token } => {
                let (facts, events) = self.accept_delegation(&token)?;
                ApiResponse::Delegation {
                    token,
                    facts,
                    events,
                }
            }
            ApiRequest::RevokeDelegation {
                revocation_id,
                reason,
            } => events(self.revoke_delegation(&revocation_id, reason)?),
            ApiRequest::Info => ApiResponse::Info { info: self.info()? },
        })
    }

    // ----- Mutations --------------------------------------------------------------------------

    /// Adds a node to the contact graph (§2.1).
    ///
    /// # Errors
    /// Fails if the node is already registered.
    pub fn register_node(
        &mut self,
        node: NodeId,
        kind: NodeKind,
        sensitivity: Option<Sensitivity>,
        criticality: Option<u32>,
    ) -> Result<Vec<Event>, KernelError> {
        if node.0.is_empty() {
            return Err(KernelError::InvalidRequest(
                "a node identifier must not be empty".to_owned(),
            ));
        }
        spiffe::parse(&node.0).map_err(KernelError::InvalidRequest)?;
        self.graph
            .add_node(node.clone(), kind, sensitivity, criticality)?;
        Ok(vec![self.emit(EventBody::NodeRegistered {
            node,
            kind,
            sensitivity,
            criticality,
        })?])
    }

    /// Declares or replaces a sink's profile and returns the new policy hash.
    ///
    /// # Errors
    /// Fails if the sink is not a registered tool, MCP server, credential or grant.
    pub fn register_sink(&mut self, profile: SinkProfile) -> Result<String, KernelError> {
        let ix = self.graph.require(&profile.sink)?;
        if sink_type(self.graph.node(ix).kind).is_none() {
            return Err(KernelError::InvalidRequest(format!(
                "{} is not a tool, MCP server, credential or grant",
                profile.sink.0
            )));
        }
        for (argument, value_type) in &profile.types {
            value::check(value_type).map_err(|why| {
                KernelError::InvalidRequest(format!("the type of {argument}: {why}"))
            })?;
        }
        self.sinks.insert(profile.sink.clone(), profile);
        self.policy_hash()
    }

    /// Records that data with `label` flowed from `from` to `to` (§2.2), and applies T1 and the
    /// fence to every node the flow newly exposed (§4.2, §4.3).
    ///
    /// # Errors
    /// Fails if either node is unknown.
    pub fn record_edge(
        &mut self,
        from: &NodeId,
        to: &NodeId,
        kind: EdgeKind,
        label: Label,
    ) -> Result<Vec<Event>, KernelError> {
        let (from_ix, to_ix) = (self.graph.require(from)?, self.graph.require(to)?);
        let untrusted = label.integrity == Integrity::Untrusted;
        let edge = self.emit(EventBody::EdgeRecorded {
            from: from.clone(),
            to: to.clone(),
            kind,
            label,
        })?;
        let newly = self.graph.insert_edge(
            from_ix,
            to_ix,
            kind,
            untrusted,
            edge.hlc.clone(),
            edge.id.clone(),
        );
        let mut events = vec![edge];
        for exposure in newly {
            let compartment = self.graph.node(exposure.node).compartment;
            if matches!(compartment, Seiqr::Susceptible | Seiqr::Recovered) {
                let exposed = self.transition(
                    exposure.node,
                    Seiqr::Exposed,
                    "received untrusted data (T1)".to_owned(),
                    vec![exposure.via],
                )?;
                let fenced = self.fence(exposure.node, &exposed.id)?;
                events.push(exposed);
                events.extend(fenced);
            }
        }
        Ok(events)
    }

    /// Decides whether an action may proceed (§6).
    ///
    /// # Errors
    /// Fails if the subject (or a minting recipient) is unknown, the resource's kind does not fit
    /// the action, or a policy errors. Callers must treat an error as a denial.
    pub fn decide(&mut self, request: &GateRequest) -> Result<Ruling, KernelError> {
        // Tick a copy, so a request that fails does not even advance the clock.
        let mut clock = self.clock.clone();
        let now = clock.tick();
        let Assessment {
            subject,
            subject_compartment,
            facts,
            verdict,
            policies,
            reasons,
            accepted,
        } = self.assess(request, &now)?;
        self.clock = clock;

        let decision = self.emit_at(
            now.clone(),
            EventBody::Decision {
                subject: request.subject.clone(),
                action: action_name(request.action).to_owned(),
                resource: Some(request.resource.clone()),
                verdict,
                policy: policies.join(","),
                reasons: reasons.clone(),
                argument_labels: request
                    .arguments
                    .iter()
                    .map(|(name, argument)| (name.clone(), argument.label.clone()))
                    .collect(),
            },
        )?;
        // Every acceptance by type or binding is a declassification, recorded for this decision
        // alone. It names the decision, and expired before it was made (at causal time zero), so
        // it covers nothing else; neither depends on the clock, so a replay records it the same.
        let decision_id = decision.id.0.clone();
        let mut events = vec![decision];
        if verdict != Verdict::Deny {
            for (name, reference, how) in accepted {
                let (kind, validator, approved_by) = match how {
                    Acceptance::Typed(value_type) => ("typed", value::validator(&value_type), None),
                    Acceptance::Bound => (
                        "bound",
                        "delegation".to_owned(),
                        self.authority
                            .get(&request.subject)
                            .and_then(|authority| authority.principal.clone()),
                    ),
                };
                events.push(self.emit(EventBody::EndorsementGranted {
                    value: reference,
                    endorsement: Endorsement {
                        id: format!("{kind}:{decision_id}:{name}"),
                        sink: request.resource.0.clone(),
                        validator,
                        fields: vec![name],
                        expires: Hlc {
                            wall_ms: 0,
                            logical: 0,
                            node: now.node.clone(),
                        },
                    },
                    approved_by,
                })?);
            }
        }
        if verdict == Verdict::Deny && subject_compartment == Seiqr::Exposed && facts.is_trifecta()
        {
            let evidence = vec![events[0].id.clone()];
            let infected = self.transition(
                subject,
                Seiqr::Infected,
                "denied a high-sensitivity action while exposed (T2)".to_owned(),
                evidence,
            )?;
            let fenced = self.fence(subject, &infected.id)?;
            events.push(infected);
            events.extend(fenced);
        }
        if verdict == Verdict::Allow && request.action == GateAction::RequestCredential {
            self.holdings
                .entry(request.subject.clone())
                .or_default()
                .insert(request.resource.clone());
        }
        Ok(Ruling {
            verdict,
            policy: policies.join(","),
            reasons,
            events,
        })
    }

    /// What the gate would decide on `request` now, without recording a decision, moving the
    /// subject between compartments, or advancing the clock. A caller uses it to ask a human for
    /// an approval *before* submitting an action: submitting an exposed subject's unapproved
    /// high-sensitivity action would make it infected (T2) before anyone could answer.
    ///
    /// # Errors
    /// Fails exactly when [`Kernel::decide`] would.
    pub fn evaluate(&self, request: &GateRequest) -> Result<Evaluation, KernelError> {
        let now = self.clock.clone().tick();
        let Assessment {
            verdict,
            policies,
            reasons,
            ..
        } = self.assess(request, &now)?;
        Ok(Evaluation {
            verdict,
            policy: policies.join(","),
            reasons,
        })
    }

    /// The pure part of the gate: facts, Cedar verdict and reasons for `request` at time `now`.
    fn assess(&self, request: &GateRequest, now: &Hlc) -> Result<Assessment, KernelError> {
        let subject = self.graph.require(&request.subject)?;
        let resource = self.graph.index_of(&request.resource);
        let expected = match request.action {
            GateAction::CallTool => SinkType::Tool,
            GateAction::RequestCredential | GateAction::MintCredential => SinkType::Credential,
        };
        if let Some(resource) = resource
            && sink_type(self.graph.node(resource).kind) != Some(expected)
        {
            return Err(KernelError::InvalidRequest(format!(
                "{} cannot be the resource of {:?}",
                request.resource.0, request.action
            )));
        }
        let subject_compartment = self.graph.node(subject).compartment;
        let compartment = match request.action {
            GateAction::MintCredential => {
                let recipient = request.recipient.as_ref().ok_or_else(|| {
                    KernelError::InvalidRequest("mint_credential needs a recipient".to_owned())
                })?;
                let recipient = self.graph.require(recipient)?;
                worst(subject_compartment, self.graph.node(recipient).compartment)
            }
            GateAction::CallTool | GateAction::RequestCredential => subject_compartment,
        };

        let profile = self.profile(&request.resource, resource);
        let names: Vec<&String> = match &profile.authority_args {
            Some(names) => names.iter().collect(),
            None => request.arguments.keys().collect(),
        };
        // Looked up at most once: a request may hold far more arguments than there are bindings.
        let bound =
            LazyCell::new(|| self.bound(&request.subject, request.action, &request.resource, now));
        let mut authority = Standing::Trusted;
        let mut untrusted_names = Vec::new();
        let mut endorsed_names = Vec::new();
        let mut accepted = Vec::new();
        for name in names {
            let Some(argument) = request.arguments.get(name) else {
                continue;
            };
            let reference = reference(name, argument)?;
            let mut standing = self.endorsements.standing(
                &request.resource,
                name,
                reference.as_deref(),
                &argument.label,
                now,
            );
            // An untrusted argument still stands when its principal bound it to this value, or
            // when the value is of the type the sink declares for it. Both need an exact
            // reference, so that what the kernel checked is what the sink receives.
            if standing == Standing::Untrusted
                && let Some(reference) = reference
            {
                let how = if bound
                    .get(name.as_str())
                    .is_some_and(|values| binds(values, &reference, argument.data.as_ref()))
                {
                    Some(Acceptance::Bound)
                } else {
                    profile
                        .types
                        .get(name)
                        .zip(argument.data.as_ref())
                        .filter(|(value_type, data)| value::conforms(value_type, data))
                        .map(|(value_type, _)| Acceptance::Typed(value_type.clone()))
                };
                if let Some(how) = how {
                    standing = Standing::Endorsed;
                    accepted.push((name.clone(), reference, how));
                }
            }
            match standing {
                Standing::Untrusted => untrusted_names.push(name.clone()),
                Standing::Endorsed => endorsed_names.push(name.clone()),
                Standing::Trusted => {}
            }
            authority = authority.max(standing);
        }
        let facts = Facts {
            compartment,
            sensitivity: profile.sensitivity,
            // Refined mode never applies to credentials: holding authority while exposed is
            // exactly what the fence forbids (§4.3, INV-1).
            refined: profile.refined && request.action == GateAction::CallTool,
            authority,
            confidentiality_ok: request
                .arguments
                .values()
                .all(|argument| argument.label.confidentiality <= profile.accepts),
            escalate: profile.escalate,
            in_scope: self.in_scope(&request.subject, request.action, &request.resource, now),
        };
        let ruling =
            self.policy
                .evaluate(&request.subject, request.action, &request.resource, &facts)?;
        let mut reasons = ruling
            .policies
            .iter()
            .map(|policy| match policy.as_str() {
                "untrusted-authority" | "untrusted-authority-escalate" => {
                    format!("untrusted_authority:{}", untrusted_names.join(","))
                }
                "low-sink" | "high-sink" => "permitted".to_owned(),
                other => other.to_owned(),
            })
            .collect::<Vec<_>>();
        if ruling.verdict != Verdict::Deny {
            let by = |kind: fn(&Acceptance) -> bool| {
                accepted
                    .iter()
                    .filter(|(_, _, how)| kind(how))
                    .map(|(name, _, _)| name.as_str())
                    .collect::<Vec<_>>()
            };
            let typed = by(|how| matches!(how, Acceptance::Typed(_)));
            let bound = by(|how| matches!(how, Acceptance::Bound));
            let recorded = endorsed_names
                .iter()
                .filter(|name| !typed.contains(&name.as_str()) && !bound.contains(&name.as_str()))
                .map(String::as_str)
                .collect::<Vec<_>>();
            for (prefix, names) in [("endorsed", recorded), ("typed", typed), ("bound", bound)] {
                if !names.is_empty() {
                    reasons.push(format!("{prefix}:{}", names.join(",")));
                }
            }
        }
        reasons.sort();
        reasons.dedup();
        Ok(Assessment {
            subject,
            subject_compartment,
            facts,
            verdict: ruling.verdict,
            policies: ruling.policies,
            reasons,
            accepted,
        })
    }

    /// Records an endorsement (§5.3).
    ///
    /// # Errors
    /// Fails if the approver is not a registered principal, or the endorsement covers no
    /// arguments.
    pub fn endorse(
        &mut self,
        value: String,
        endorsement: Endorsement,
        approved_by: Option<NodeId>,
    ) -> Result<Vec<Event>, KernelError> {
        if endorsement.fields.is_empty() {
            return Err(KernelError::InvalidRequest(
                "an endorsement must cover at least one argument".to_owned(),
            ));
        }
        if let Some(approver) = &approved_by {
            let ix = self.graph.require(approver)?;
            if self.graph.node(ix).kind != NodeKind::Principal {
                return Err(KernelError::InvalidRequest(format!(
                    "{} is not a principal",
                    approver.0
                )));
            }
        }
        let event = self.emit(EventBody::EndorsementGranted {
            value: value.clone(),
            endorsement: endorsement.clone(),
            approved_by,
        })?;
        self.endorsements.record(&value, &endorsement, &event.hlc);
        Ok(vec![event])
    }

    /// Records a containment action. A successful `credential_revoke` or higher quarantines the
    /// target (T3, §4.2).
    ///
    /// # Errors
    /// Fails if the target is unknown.
    pub fn contain(
        &mut self,
        target: &NodeId,
        rung: Rung,
        actuator: String,
        outcome: Outcome,
        detail: Option<String>,
    ) -> Result<Vec<Event>, KernelError> {
        let ix = self.graph.require(target)?;
        let action = self.emit(EventBody::ContainmentAction {
            target: target.clone(),
            rung,
            actuator: actuator.clone(),
            outcome,
            detail,
        })?;
        let mut events = vec![action];
        let compartment = self.graph.node(ix).compartment;
        if outcome == Outcome::Succeeded
            && rung >= Rung::CredentialRevoke
            && matches!(
                compartment,
                Seiqr::Susceptible | Seiqr::Exposed | Seiqr::Infected
            )
        {
            let evidence = vec![events[0].id.clone()];
            let quarantined = self.transition(
                ix,
                Seiqr::Quarantined,
                format!("{rung:?} applied by {actuator} (T3)"),
                evidence,
            )?;
            let fenced = self.fence(ix, &quarantined.id)?;
            events.push(quarantined);
            events.extend(fenced);
            // The authority delegated to the quarantined node ends, and with it everything it
            // handed on: every token containing its block is refused (§8.4).
            let own = self
                .authority
                .get(target)
                .and_then(|authority| authority.revocation_ids.last().cloned());
            if let Some(own) = own
                && !self.revoked_delegations.contains(&own)
            {
                events
                    .extend(self.revoke_delegation(&own, format!("{} was quarantined", target.0))?);
            }
        }
        Ok(events)
    }

    /// Requests revocation of a credential and everything derived from it, parents first (§8),
    /// on an operator's or a broker's behalf rather than through the fence. Members whose
    /// revocation was already requested are skipped, so asking twice records nothing new.
    ///
    /// # Errors
    /// Fails if the node is unknown or is not a credential or grant.
    pub fn revoke(
        &mut self,
        credential: &NodeId,
        backend: String,
    ) -> Result<Vec<Event>, KernelError> {
        let root = self.graph.require(credential)?;
        if !matches!(
            self.graph.node(root).kind,
            NodeKind::Credential | NodeKind::Grant
        ) {
            return Err(KernelError::InvalidRequest(format!(
                "{} is not a credential or grant",
                credential.0
            )));
        }
        self.request_closures(&[root], &backend, None)
    }

    /// Like [`Kernel::revoke`] for several credentials at once, in one batch: a credential derived
    /// from another in the list is requested through that one's closure, after its parent (§8.2).
    ///
    /// # Errors
    /// Fails if a node is unknown or is not a credential or grant.
    pub fn revoke_all(
        &mut self,
        credentials: &[NodeId],
        backend: String,
    ) -> Result<Vec<Event>, KernelError> {
        let mut roots = Vec::new();
        for credential in credentials {
            let root = self.graph.require(credential)?;
            if !matches!(
                self.graph.node(root).kind,
                NodeKind::Credential | NodeKind::Grant
            ) {
                return Err(KernelError::InvalidRequest(format!(
                    "{} is not a credential or grant",
                    credential.0
                )));
            }
            roots.push(root);
        }
        self.request_closures(&roots, &backend, None)
    }

    /// Records a probe of a revoked credential (§8.3): what was tried, what came back, and
    /// whether that shows the credential no longer works (`verified`), that it still does
    /// (`live`), or neither. Containment counts a revocation as done only once a probe with
    /// `verified` set is recorded.
    ///
    /// # Errors
    /// Fails if the credential is unknown or its revocation was never requested (a probe means
    /// nothing without a revocation to check), or if the probe is both `verified` and `live`.
    pub fn record_probe(
        &mut self,
        credential: &NodeId,
        probe: String,
        observed: String,
        verified: bool,
        live: bool,
        times: Times,
    ) -> Result<Vec<Event>, KernelError> {
        self.require_requested(credential)?;
        if verified && live {
            return Err(KernelError::InvalidRequest(
                "a probe cannot see a credential both live and dead".to_owned(),
            ));
        }
        Ok(vec![self.emit(EventBody::RevocationProbed {
            credential: credential.clone(),
            probe,
            observed,
            verified,
            live,
            expires_ms: times.expires_ms,
            asked_ms: times.asked_ms,
        })?])
    }

    /// Records that work on a revocation ended without a probe showing the credential dead
    /// (§8.3): it expired, or its issuer cannot revoke it. This proves nothing and changes no
    /// state, so containment stays incomplete.
    ///
    /// # Errors
    /// Fails if the credential is unknown or its revocation was never requested, or if it is said
    /// to have expired without an expiry or before it.
    pub fn close_revocation(
        &mut self,
        credential: &NodeId,
        outcome: Unproven,
        times: Times,
        detail: String,
    ) -> Result<Vec<Event>, KernelError> {
        self.require_requested(credential)?;
        // Tick a copy, so a request that fails does not even advance the clock.
        let mut clock = self.clock.clone();
        let hlc = clock.tick();
        if outcome == Unproven::Expired
            && times
                .expires_ms
                .is_none_or(|expires_ms| hlc.wall_ms < expires_ms)
        {
            return Err(KernelError::InvalidRequest(format!(
                "{} has not expired",
                credential.0
            )));
        }
        self.clock = clock;
        Ok(vec![self.emit_at(
            hlc,
            EventBody::RevocationClosed {
                credential: credential.clone(),
                outcome,
                expires_ms: times.expires_ms,
                asked_ms: times.asked_ms,
                detail,
            },
        )?])
    }

    fn require_requested(&self, credential: &NodeId) -> Result<(), KernelError> {
        self.graph.require(credential)?;
        if self.revoked.contains(credential) {
            return Ok(());
        }
        Err(KernelError::InvalidRequest(format!(
            "no revocation of {} was requested",
            credential.0
        )))
    }

    /// Releases a quarantined node into a fresh epoch (T4, §9).
    ///
    /// # Errors
    /// Fails if the node is unknown or not quarantined, or the approver is not a principal.
    pub fn release(
        &mut self,
        node: &NodeId,
        criteria: Vec<String>,
        approved_by: Option<NodeId>,
    ) -> Result<Vec<Event>, KernelError> {
        let ix = self.graph.require(node)?;
        if self.graph.node(ix).compartment != Seiqr::Quarantined {
            return Err(KernelError::InvalidTransition(format!(
                "{} is not quarantined",
                node.0
            )));
        }
        if let Some(approver) = &approved_by {
            let approver = self.graph.require(approver)?;
            if self.graph.node(approver).kind != NodeKind::Principal {
                return Err(KernelError::InvalidRequest(
                    "approver must be a principal".to_owned(),
                ));
            }
        }
        let released = self.emit(EventBody::Released {
            node: node.clone(),
            criteria,
            approved_by,
        })?;
        self.graph.start_epoch(ix, released.hlc.clone())?;
        self.holdings.remove(node);
        let evidence = vec![released.id.clone()];
        let changed =
            self.transition(ix, Seiqr::Recovered, "released (T4)".to_owned(), evidence)?;
        Ok(vec![released, changed])
    }

    /// Delegates `principal`'s authority to `actor` and mints the token that carries it (§5.5).
    /// Records a `delegates` edge from the principal and the delegation itself.
    ///
    /// # Errors
    /// Fails if the principal or actor is unknown or of the wrong kind, a grant or limit is
    /// invalid, or the token cannot be built.
    pub fn mint_delegation(
        &mut self,
        principal: &NodeId,
        actor: &NodeId,
        grants: Vec<Grant>,
        bindings: &[BindingRequest],
        ttl_ms: u64,
        max_depth: u32,
    ) -> Result<(String, DelegationFacts, Vec<Event>), KernelError> {
        self.require_kind(principal, NodeKind::Principal)?;
        self.require_kind(actor, NodeKind::Agent)?;
        check_ttl(ttl_ms)?;
        let bindings = bindings
            .iter()
            .map(|request| {
                let values = request
                    .values
                    .iter()
                    .map(|data| {
                        value::reference(data).ok_or_else(|| {
                            KernelError::InvalidRequest(format!(
                                "{data} cannot be bound: it holds a number its canonical form would not keep exactly"
                            ))
                        })
                    })
                    .collect::<Result<BTreeSet<_>, _>>()?;
                Ok(Binding {
                    action: request.action.clone(),
                    resource: request.resource.clone(),
                    argument: request.argument.clone(),
                    values: values.into_iter().collect(),
                })
            })
            .collect::<Result<Vec<_>, KernelError>>()?;
        let mut clock = self.clock.clone();
        let issued = clock.tick();
        let expires_ms = issued.wall_ms.saturating_add(ttl_ms);
        let next = self.next_key(&[b"mint", principal.0.as_bytes(), actor.0.as_bytes()])?;
        let token = delegation::mint(
            &self.token_key,
            &next,
            &delegation::Root {
                principal,
                actor,
                grants: &grants,
                bindings: &bindings,
                issued: &issued,
                expires_ms,
                max_depth,
            },
        )?;
        let facts = self.with_trust(|trust, revoked| {
            delegation::verify(&token, trust, issued.wall_ms, revoked)
        })?;
        self.clock = clock;
        let events = self.record_delegation(principal, &facts, label::bottom())?;
        Ok((token, facts, events))
    }

    /// Hands the authority `token` carries from its current actor on to `to`, narrowed by
    /// `grants` (empty keeps it), `ttl_ms` and `max_depth` (§5.5). The hop is co-signed with the
    /// delegator's compartment as this kernel knows it, and a `delegates` edge is recorded, so a
    /// delegator's exposure reaches the delegate both in this graph and in the token.
    ///
    /// # Errors
    /// Fails if the token does not verify, its current actor or `to` is not a registered agent,
    /// the delegator is quarantined, its delegation allows no further hops, or a narrowing is
    /// invalid.
    pub fn delegate(
        &mut self,
        token: &str,
        to: &NodeId,
        grants: &[Grant],
        ttl_ms: Option<u64>,
        max_depth: Option<u32>,
    ) -> Result<(String, DelegationFacts, Vec<Event>), KernelError> {
        self.require_kind(to, NodeKind::Agent)?;
        let now = self.clock.clone().tick();
        let parent = self
            .with_trust(|trust, revoked| delegation::verify(token, trust, now.wall_ms, revoked))?;
        let delegator = self.require_kind(&parent.actor, NodeKind::Agent)?;
        let compartment = self.graph.node(delegator).compartment;
        if compartment == Seiqr::Quarantined {
            return Err(KernelError::Policy(format!(
                "{} is quarantined and may not hand authority on",
                parent.actor.0
            )));
        }
        if let Some(ttl_ms) = ttl_ms {
            check_ttl(ttl_ms)?;
        }
        let mut clock = self.clock.clone();
        let latest = parent.hops.last().map_or(&parent.issued, |hop| &hop.hlc);
        clock.observe(latest)?;
        let hlc = clock.tick();
        let next = self.next_key(&[b"delegate", token.as_bytes(), to.0.as_bytes()])?;
        let (token, facts) = self.with_trust(|trust, revoked| {
            delegation::delegate(
                token,
                trust,
                hlc.wall_ms,
                revoked,
                &self.token_key,
                next,
                &delegation::Hop {
                    actor: to,
                    hlc: &hlc,
                    compartment,
                    grants,
                    expires_ms: ttl_ms.map(|ttl_ms| hlc.wall_ms.saturating_add(ttl_ms)),
                    max_depth,
                },
            )
        })?;
        self.clock = clock;
        let events = self.record_delegation(&parent.actor, &facts, label::bottom())?;
        Ok((token, facts, events))
    }

    /// Verifies a delegation token minted here or by a trusted kernel, and merges its latest
    /// timestamp into the local clock (a receive, §2.3). Records nothing.
    ///
    /// # Errors
    /// Fails if the token does not verify now.
    pub fn verify_delegation(&mut self, token: &str) -> Result<DelegationFacts, KernelError> {
        let now = self.clock.clone().tick();
        let facts = self
            .with_trust(|trust, revoked| delegation::verify(token, trust, now.wall_ms, revoked))?;
        self.clock.observe(latest_hlc(&facts))?;
        Ok(facts)
    }

    /// Accepts a delegation token another kernel issued (§5.5). The current actor must be a
    /// registered agent; its delegator is registered if this kernel has not seen it. The
    /// `delegates` edge into the actor carries an untrusted label when the chain reports exposure,
    /// so the actor is exposed here too (T1), and the actor's authority is bounded by the token.
    ///
    /// # Errors
    /// Fails if the token does not verify or its current actor is not a registered agent.
    pub fn accept_delegation(
        &mut self,
        token: &str,
    ) -> Result<(DelegationFacts, Vec<Event>), KernelError> {
        let now = self.clock.clone().tick();
        let facts = self
            .with_trust(|trust, revoked| delegation::verify(token, trust, now.wall_ms, revoked))?;
        self.require_kind(&facts.actor, NodeKind::Agent)?;
        let mut clock = self.clock.clone();
        clock.observe(latest_hlc(&facts))?;
        self.clock = clock;
        let delegator = facts
            .hops
            .last()
            .map_or(&facts.principal, |hop| &hop.delegator)
            .clone();
        let mut events = Vec::new();
        if self.graph.index_of(&delegator).is_none() {
            let kind = if facts.hops.is_empty() {
                NodeKind::Principal
            } else {
                NodeKind::Agent
            };
            events.extend(self.register_node(delegator.clone(), kind, None, None)?);
        }
        let label = if facts.exposed {
            Label {
                integrity: Integrity::Untrusted,
                ..label::bottom()
            }
        } else {
            label::bottom()
        };
        events.extend(self.record_delegation(&delegator, &facts, label)?);
        Ok((facts, events))
    }

    /// Revokes a delegation block (§8.4): every token containing it is refused from now on, and
    /// every agent whose authority came through it loses that authority. Revoking a block twice
    /// records nothing new.
    ///
    /// # Errors
    /// Fails if the identifier is not lowercase hex.
    pub fn revoke_delegation(
        &mut self,
        revocation_id: &str,
        reason: String,
    ) -> Result<Vec<Event>, KernelError> {
        if revocation_id.is_empty()
            || revocation_id.len() > 256
            || !revocation_id.len().is_multiple_of(2)
            || !revocation_id
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(KernelError::InvalidRequest(
                "a revocation identifier is lowercase hex".to_owned(),
            ));
        }
        if !self.revoked_delegations.insert(revocation_id.to_owned()) {
            return Ok(Vec::new());
        }
        Ok(vec![self.emit(EventBody::DelegationRevoked {
            revocation_id: revocation_id.to_owned(),
            reason,
        })?])
    }

    // ----- Queries ----------------------------------------------------------------------------

    /// A node's compartment.
    ///
    /// # Errors
    /// Fails if the node is unknown.
    pub fn compartment(&self, node: &NodeId) -> Result<Seiqr, KernelError> {
        Ok(self.graph.node(self.graph.require(node)?).compartment)
    }

    /// Every exposed node, in order of exposure.
    #[must_use]
    pub fn exposure(&self) -> Vec<ExposedNode> {
        self.graph
            .exposed()
            .into_iter()
            .map(|(ix, since, _)| {
                let node = self.graph.node(ix);
                ExposedNode {
                    node: node.id.clone(),
                    since,
                    compartment: node.compartment,
                }
            })
            .collect()
    }

    /// The tools a subject may see (§6.3): those a well-formed call could be allowed or escalated
    /// on, given the subject's compartment and the policies in force.
    ///
    /// # Errors
    /// Fails if the subject is unknown or a policy errors.
    pub fn visible_tools(
        &self,
        subject: &NodeId,
        tools: &[NodeId],
    ) -> Result<Vec<NodeId>, KernelError> {
        let compartment = self.graph.node(self.graph.require(subject)?).compartment;
        let now = self.clock.clone().tick();
        let mut visible = Vec::new();
        for tool in tools {
            let profile = self.profile(tool, self.graph.index_of(tool));
            let facts = Facts {
                compartment,
                sensitivity: profile.sensitivity,
                refined: profile.refined,
                authority: Standing::Trusted,
                confidentiality_ok: true,
                escalate: profile.escalate,
                in_scope: self.in_scope(subject, GateAction::CallTool, tool, &now),
            };
            if self
                .policy
                .evaluate(subject, GateAction::CallTool, tool, &facts)?
                .verdict
                != Verdict::Deny
            {
                visible.push(tool.clone());
            }
        }
        Ok(visible)
    }

    /// A credential and everything derived from it, parents first (§8.1).
    ///
    /// # Errors
    /// Fails if the credential is unknown.
    pub fn derivation_closure(&self, credential: &NodeId) -> Result<Vec<NodeId>, KernelError> {
        let ix = self.graph.require(credential)?;
        Ok(self
            .graph
            .derivation_closure(ix)
            .into_iter()
            .map(|ix| self.graph.node(ix).id.clone())
            .collect())
    }

    /// Signs a checkpoint over the log so far (§10.2).
    ///
    /// # Errors
    /// Fails if the log is empty.
    pub fn checkpoint(&mut self) -> Result<Checkpoint, KernelError> {
        // Check before ticking: a failed operation must not even advance the clock.
        let Some(head) = self.log.head().cloned() else {
            return Err(KernelError::InvalidRequest("the log is empty".to_owned()));
        };
        let hlc = self.clock.tick();
        evidence::sign_checkpoint(&self.checkpoint_key, &head, hlc)
    }

    /// The latest log entry, whether or not [`Kernel::log`] holds it.
    #[must_use]
    pub fn log_head(&self) -> Option<&LogEntry> {
        self.log.head()
    }

    /// The evidence log: every entry, unless the kernel resumed from a snapshot, in which case the
    /// entries after the snapshot's.
    #[must_use]
    pub fn log(&self) -> &[LogEntry] {
        self.log.entries()
    }

    /// Verifies a chain and, optionally, a checkpoint over it (§10). Returns what is wrong.
    ///
    /// # Errors
    /// Fails if `public_key` is malformed.
    pub fn verify_log(
        &self,
        entries: &[LogEntry],
        checkpoint: Option<&Checkpoint>,
        public_key: Option<&str>,
    ) -> Result<Vec<String>, KernelError> {
        let mut problems = evidence::verify_chain(entries);
        if let Some(checkpoint) = checkpoint {
            let key = match public_key {
                Some(text) => evidence::parse_public_key(text)?,
                None => self.checkpoint_key.verifying_key(),
            };
            problems.extend(evidence::verify_checkpoint(checkpoint, entries, &key));
        }
        Ok(problems)
    }

    /// Requests that `policies` would newly permit (§6.6); empty if they only narrow.
    ///
    /// # Errors
    /// Fails if the policies do not validate.
    pub fn check_policies(&self, policies: &str) -> Result<Vec<String>, KernelError> {
        let known = self
            .graph
            .nodes()
            .map(|(_, node)| (node.id.clone(), sink_type(node.kind)))
            .collect::<Vec<_>>();
        self.policy.check_narrowing(policies, &known)
    }

    /// Mints a provenance token for data leaving this kernel from `subject` (§5.4). Data from an
    /// exposed node is untrusted whatever its label says (P3).
    ///
    /// # Errors
    /// Fails if the subject is unknown.
    pub fn mint_token(&mut self, subject: &NodeId, label: &Label) -> Result<String, KernelError> {
        let ix = self.graph.require(subject)?;
        let mut label = label.clone();
        if self.graph.node(ix).exposed_since().is_some() {
            label = label::join(
                &label,
                &Label {
                    integrity: Integrity::Untrusted,
                    ..label::bottom()
                },
            );
        }
        let hlc = self.clock.tick();
        token::mint(&self.token_key, subject, &label, &hlc)
    }

    /// Verifies a token minted by this kernel or a trusted one, and merges its timestamp into the
    /// local clock (a receive, §2.3).
    ///
    /// # Errors
    /// Fails if the token does not verify or its timestamp is too far in the future.
    pub fn verify_token(&mut self, token: &str) -> Result<TokenFacts, KernelError> {
        let mut roots = vec![self.token_key.public()];
        roots.extend(self.trusted_kernels.iter().copied());
        let facts = token::verify(token, &roots, &roots)?;
        self.clock.observe(&facts.hlc)?;
        Ok(facts)
    }

    /// Static facts about this kernel.
    ///
    /// # Errors
    /// Fails if the policy hash cannot be computed.
    pub fn info(&self) -> Result<KernelInfo, KernelError> {
        let checkpoint_key = self.checkpoint_key.verifying_key();
        Ok(KernelInfo {
            kernel: self.kernel.clone(),
            episode: self.episode.clone(),
            spec: SpecVersion::V0_1,
            version: env!("CARGO_PKG_VERSION").to_owned(),
            policy_hash: self.policy_hash()?,
            checkpoint_key_id: evidence::key_id(&checkpoint_key),
            checkpoint_key: hex::encode(checkpoint_key.as_bytes()),
            token_key: self.token_key.public().to_bytes_hex(),
        })
    }

    /// Hash of the policy in force: the baseline, the extra policies and every sink profile.
    ///
    /// # Errors
    /// Fails if the policy cannot be serialized.
    pub fn policy_hash(&self) -> Result<String, KernelError> {
        let policy = serde_json::json!({
            "baseline": gate::BASELINE_POLICIES,
            "extra": self.policy.extra(),
            "sinks": self.sinks.values().collect::<Vec<_>>(),
        });
        Ok(format!(
            "sha256:{}",
            evidence::sha256_hex(evidence::canonical_json(&policy)?.as_bytes())
        ))
    }

    /// Credentials each node holds, for invariant checks.
    #[must_use]
    pub fn holdings(&self) -> &BTreeMap<NodeId, BTreeSet<NodeId>> {
        &self.holdings
    }

    /// Credentials whose revocation has been requested.
    #[must_use]
    pub fn revoked(&self) -> &BTreeSet<NodeId> {
        &self.revoked
    }

    /// The contact graph.
    #[must_use]
    pub fn graph(&self) -> &Graph {
        &self.graph
    }

    // ----- Internals --------------------------------------------------------------------------

    fn emit(&mut self, body: EventBody) -> Result<Event, KernelError> {
        let hlc = self.clock.tick();
        self.emit_at(hlc, body)
    }

    fn emit_at(&mut self, hlc: Hlc, body: EventBody) -> Result<Event, KernelError> {
        let seq = self.log.next_seq();
        let event = Event {
            spec: SpecVersion::V0_1,
            id: EventId(format!("{seq}@{}", self.kernel.0)),
            episode: self.episode.clone(),
            hlc,
            actor: self.kernel.clone(),
            body,
        };
        self.log.append(event.clone())?;
        Ok(event)
    }

    fn transition(
        &mut self,
        ix: Ix,
        to: Seiqr,
        reason: String,
        evidence: Vec<EventId>,
    ) -> Result<Event, KernelError> {
        let node = self.graph.node(ix);
        let (id, from) = (node.id.clone(), node.compartment);
        self.graph.set_compartment(ix, to);
        self.emit(EventBody::StateChanged {
            node: id,
            from,
            to,
            reason,
            evidence,
        })
    }

    /// The fence (§4.3): request revocation of every high-sensitivity credential the node holds,
    /// with its derivation closure, parents first. `cause` is the transition that fenced it.
    fn fence(&mut self, ix: Ix, cause: &EventId) -> Result<Vec<Event>, KernelError> {
        let holder = self.graph.node(ix).id.clone();
        let held = self.holdings.get(&holder).cloned().unwrap_or_default();
        let roots: Vec<Ix> = held
            .iter()
            .filter_map(|credential| {
                let root = self.graph.index_of(credential)?;
                (self.profile(credential, Some(root)).sensitivity == Sensitivity::High)
                    .then_some(root)
            })
            .collect();
        self.request_closures(&roots, UNASSIGNED_BACKEND, Some(cause))
    }

    /// Requests the closures of `roots` as one batch numbered from 0, parents first across the
    /// whole batch: a root that another root's closure reaches is requested through that closure,
    /// after its parent, rather than first because of where it sorts.
    fn request_closures(
        &mut self,
        roots: &[Ix],
        backend: &str,
        cause: Option<&EventId>,
    ) -> Result<Vec<Event>, KernelError> {
        let closures: Vec<BTreeSet<Ix>> = roots
            .iter()
            .map(|&root| self.graph.derivation_closure(root).into_iter().collect())
            .collect();
        // How many other roots reach each root: those reached by none go first. Sorting (not
        // dropping) keeps a cycle of roots from revoking nothing.
        let mut ranked: Vec<(usize, usize, Ix)> = roots
            .iter()
            .enumerate()
            .map(|(position, &root)| {
                let reached_by = closures
                    .iter()
                    .enumerate()
                    .filter(|(other, closure)| *other != position && closure.contains(&root))
                    .count();
                (reached_by, position, root)
            })
            .collect();
        ranked.sort_unstable();
        let mut order = 0;
        let mut events = Vec::new();
        for (_, _, root) in ranked {
            events.extend(self.request_closure(root, backend, cause, &mut order)?);
        }
        Ok(events)
    }

    /// Requests revocation of `root`'s derivation closure, parents first, numbering each request
    /// from `order`. Members already requested are skipped.
    fn request_closure(
        &mut self,
        root: Ix,
        backend: &str,
        cause: Option<&EventId>,
        order: &mut u32,
    ) -> Result<Vec<Event>, KernelError> {
        let closure = self.graph.derivation_closure(root);
        let members = closure.iter().copied().collect::<BTreeSet<_>>();
        let mut events = Vec::new();
        for member in closure {
            let id = self.graph.node(member).id.clone();
            if !self.revoked.insert(id.clone()) {
                continue;
            }
            let derived_from = (member != root)
                .then(|| {
                    self.graph
                        .sources(member, EdgeKind::Derives)
                        .into_iter()
                        .find(|parent| members.contains(parent))
                        .map(|parent| self.graph.node(parent).id.clone())
                })
                .flatten();
            events.push(self.emit(EventBody::RevocationRequested {
                credential: id,
                derived_from,
                order: *order,
                backend: backend.to_owned(),
                cause: cause.cloned(),
            })?);
            *order += 1;
        }
        Ok(events)
    }

    /// The node's index, if it is registered with `kind`.
    fn require_kind(&self, node: &NodeId, kind: NodeKind) -> Result<Ix, KernelError> {
        let ix = self.graph.require(node)?;
        if self.graph.node(ix).kind != kind {
            return Err(KernelError::InvalidRequest(format!(
                "{} is not a {}",
                node.0,
                match kind {
                    NodeKind::Principal => "principal",
                    _ => "registered agent",
                }
            )));
        }
        Ok(ix)
    }

    /// Runs `f` with the keys this kernel trusts for delegations and the blocks it has revoked.
    fn with_trust<T>(
        &self,
        f: impl FnOnce(&Trust<'_>, &BTreeSet<String>) -> Result<T, KernelError>,
    ) -> Result<T, KernelError> {
        let mut kernels = vec![self.token_key.public()];
        kernels.extend(self.trusted_kernels.iter().copied());
        let trust = Trust {
            roots: &kernels,
            kernels: &kernels,
            domains: &self.trust_domains,
        };
        f(&trust, &self.revoked_delegations)
    }

    /// The key pair that signs the next block of a delegation token, derived from the key seed,
    /// the episode, the next log position and `parts`, so the same history yields the same token.
    fn next_key(&self, parts: &[&[u8]]) -> Result<biscuit_auth::KeyPair, KernelError> {
        let mut hash = Sha256::new();
        hash.update(self.delegation_seed);
        hash.update(self.episode.as_bytes());
        hash.update(self.log.next_seq().to_be_bytes());
        for part in parts {
            hash.update((part.len() as u64).to_be_bytes());
            hash.update(part);
        }
        token::keypair_from_seed(&hash.finalize().into())
    }

    /// Records a delegation the kernel minted, handed on or accepted: the `delegates` edge from
    /// `delegator` with `label`, then the `delegated` event, and bounds the actor's authority.
    fn record_delegation(
        &mut self,
        delegator: &NodeId,
        facts: &DelegationFacts,
        label: Label,
    ) -> Result<Vec<Event>, KernelError> {
        let mut events = self.record_edge(delegator, &facts.actor, EdgeKind::Delegates, label)?;
        events.push(self.emit(EventBody::Delegated {
            principal: facts.principal.clone(),
            delegator: delegator.clone(),
            actor: facts.actor.clone(),
            grants: facts.grants.clone(),
            bindings: facts.bindings.clone(),
            expires_ms: facts.expires_ms,
            depth_left: facts.depth_left,
            revocation_ids: facts.revocation_ids.clone(),
        })?);
        self.authority.insert(
            facts.actor.clone(),
            Authority {
                principal: Some(facts.principal.clone()),
                grants: facts.grants.clone(),
                bindings: facts.bindings.clone(),
                expires_ms: facts.expires_ms,
                revocation_ids: facts.revocation_ids.clone(),
            },
        );
        Ok(events)
    }

    /// What `subject`'s principal bound each argument of `action` on `resource` to, through a
    /// delegation still in force at `now` (§5.5): the references of the values.
    fn bound(
        &self,
        subject: &NodeId,
        action: GateAction,
        resource: &NodeId,
        now: &Hlc,
    ) -> BTreeMap<&str, BTreeSet<&str>> {
        self.authority
            .get(subject)
            .filter(|authority| {
                now.wall_ms <= authority.expires_ms
                    && !authority
                        .revocation_ids
                        .iter()
                        .any(|id| self.revoked_delegations.contains(id))
            })
            .map(|authority| {
                delegation::bound(&authority.bindings, action_name(action), &resource.0)
            })
            .unwrap_or_default()
    }

    /// Whether `action` on `resource` is within the authority delegated to `subject` at `now`
    /// (§5.5). A subject never given a delegation is unrestricted; one whose delegation expired or
    /// was revoked may do nothing.
    fn in_scope(&self, subject: &NodeId, action: GateAction, resource: &NodeId, now: &Hlc) -> bool {
        self.authority.get(subject).is_none_or(|authority| {
            now.wall_ms <= authority.expires_ms
                && !authority
                    .revocation_ids
                    .iter()
                    .any(|id| self.revoked_delegations.contains(id))
                && delegation::covers(&authority.grants, action_name(action), &resource.0)
        })
    }

    /// The registered profile of a sink, or the most restrictive default (§6.5): high sensitivity
    /// unless the node says otherwise, every argument authority-bearing, public data only.
    fn profile(&self, sink: &NodeId, ix: Option<Ix>) -> SinkProfile {
        self.sinks
            .get(sink)
            .cloned()
            .unwrap_or_else(|| SinkProfile {
                sink: sink.clone(),
                sensitivity: ix
                    .and_then(|ix| self.graph.node(ix).sensitivity)
                    .unwrap_or(Sensitivity::High),
                authority_args: None,
                refined: false,
                accepts: Confidentiality::Public,
                escalate: false,
                types: BTreeMap::new(),
            })
    }
}

/// An argument's value reference: derived from its data when it has some, which a `value` it also
/// carries must equal; else the `value` it carries. `None` when its data holds a number its
/// canonical form would not keep exactly.
fn reference(name: &str, argument: &Argument) -> Result<Option<String>, KernelError> {
    let Some(data) = &argument.data else {
        return Ok(argument.value.clone());
    };
    let derived = value::reference(data);
    if let (Some(claimed), Some(derived)) = (&argument.value, &derived)
        && claimed != derived
    {
        return Err(KernelError::InvalidRequest(format!(
            "argument {name}'s value reference is not the reference of its data"
        )));
    }
    Ok(derived)
}

/// Whether the bound `values` include an argument's value (by `reference`) or, for a non-empty
/// array, every element of it: a list of recipients each the principal named.
fn binds(values: &BTreeSet<&str>, reference: &str, data: Option<&serde_json::Value>) -> bool {
    values.contains(reference)
        || data
            .and_then(serde_json::Value::as_array)
            .filter(|items| !items.is_empty())
            .is_some_and(|items| {
                items.iter().all(|item| {
                    value::reference(item).is_some_and(|element| values.contains(element.as_str()))
                })
            })
}

fn sink_type(kind: NodeKind) -> Option<SinkType> {
    match kind {
        NodeKind::Tool | NodeKind::McpServer => Some(SinkType::Tool),
        NodeKind::Credential | NodeKind::Grant => Some(SinkType::Credential),
        _ => None,
    }
}

fn action_name(action: GateAction) -> &'static str {
    match action {
        GateAction::CallTool => "call_tool",
        GateAction::RequestCredential => "request_credential",
        GateAction::MintCredential => "mint_credential",
    }
}

fn check_ttl(ttl_ms: u64) -> Result<(), KernelError> {
    if ttl_ms == 0 || ttl_ms > delegation::MAX_TTL_MS {
        return Err(KernelError::InvalidRequest(format!(
            "a delegation lasts between 1 ms and {} ms",
            delegation::MAX_TTL_MS
        )));
    }
    Ok(())
}

/// The latest timestamp a delegation token carries: its last hop's, or its minting's.
fn latest_hlc(facts: &DelegationFacts) -> &Hlc {
    facts.hops.last().map_or(&facts.issued, |hop| &hop.hlc)
}

/// The more restricted of two compartments, for decisions that involve two nodes (§6.4).
fn worst(a: Seiqr, b: Seiqr) -> Seiqr {
    let severity = |compartment| match compartment {
        Seiqr::Susceptible | Seiqr::Recovered => 0,
        Seiqr::Exposed => 1,
        Seiqr::Infected => 2,
        Seiqr::Quarantined => 3,
    };
    if severity(b) > severity(a) { b } else { a }
}

/// Builds a kernel, or resumes one, with options that [`Kernel::new`] and [`Kernel::resume`] do
/// not take.
#[derive(Debug, Clone)]
pub struct KernelBuilder {
    config: KernelConfig,
    validated: Option<String>,
}

impl KernelBuilder {
    /// A builder for a kernel configured by `config`.
    #[must_use]
    pub fn new(config: KernelConfig) -> Self {
        Self {
            config,
            validated: None,
        }
    }

    /// Skips validating the policies against the schema when `key` is [`Kernel::policy_key`] of
    /// exactly the configured policies, as stored by a caller after an earlier build validated
    /// them. Any other key is ignored and the policies are validated.
    #[must_use]
    pub fn validated_policies(mut self, key: impl Into<String>) -> Self {
        self.validated = Some(key.into());
        self
    }

    /// The kernel.
    ///
    /// # Errors
    /// As [`Kernel::new`].
    pub fn build(self) -> Result<Kernel, KernelError> {
        Kernel::build(self.config, self.validated.as_deref())
    }

    /// As [`Kernel::resume`].
    ///
    /// # Errors
    /// As [`Kernel::resume`].
    pub fn resume(self, entries: Vec<LogEntry>) -> Result<Kernel, KernelError> {
        let problems = evidence::verify_chain(&entries);
        Kernel::resume_checked(self.build()?, entries, &problems)
    }

    /// As [`Kernel::resume_trusted`].
    ///
    /// # Errors
    /// As [`Kernel::resume_trusted`].
    pub fn resume_trusted(self, entries: Vec<LogEntry>) -> Result<Kernel, KernelError> {
        let problems = evidence::verify_links(&entries);
        Kernel::resume_checked(self.build()?, entries, &problems)
    }

    /// Resumes from `snapshot`, taken after the log entry `base`, then replays `tail`, the
    /// entries after `base`. The result is the kernel [`Kernel::resume_trusted`] would rebuild
    /// from the whole log, without reading the entries up to `base`.
    ///
    /// # Errors
    /// Fails, so the caller replays the log instead, if another kernel build, kernel or episode
    /// wrote the snapshot, its authentication code does not match, it does not follow `base`,
    /// `tail` does not continue `base`, or replaying `tail` fails as in
    /// [`Kernel::resume_trusted`].
    pub fn resume_from_snapshot(
        self,
        snapshot: Snapshot,
        base: LogEntry,
        tail: Vec<LogEntry>,
    ) -> Result<Kernel, KernelError> {
        let stale =
            |why: &str| KernelError::InvalidRequest(format!("the snapshot does not apply: {why}"));
        if snapshot.format != SNAPSHOT_FORMAT || snapshot.build != Kernel::BUILD {
            return Err(stale("another kernel build wrote it"));
        }
        if base.seq != snapshot.seq || base.entry_hash != snapshot.entry_hash {
            return Err(stale("it follows another log entry"));
        }
        let mut prev = &base.entry_hash;
        for (offset, entry) in (1..).zip(&tail) {
            let seq = base.seq + offset;
            if entry.seq != seq || &entry.prev_hash != prev {
                return Err(KernelError::InvalidRequest(format!(
                    "the log does not verify: entry {seq} does not continue the snapshot's entry"
                )));
            }
            prev = &entry.entry_hash;
        }
        let mut kernel = self.build()?;
        if snapshot.kernel != kernel.kernel || snapshot.episode != kernel.episode {
            return Err(stale("another kernel or episode wrote it"));
        }
        if snapshot.mac_under(&kernel.snapshot_key)? != snapshot.mac {
            return Err(stale("its authentication code does not match"));
        }
        kernel.check_entry(&base)?;
        let state: SnapshotState = serde_json::from_value(snapshot.state)?;
        kernel.graph = state.graph;
        kernel.graph.restore()?;
        kernel.endorsements = state.endorsements;
        kernel.holdings = state.holdings;
        kernel.revoked = state.revoked;
        kernel.authority = state.authority;
        kernel.revoked_delegations = state.revoked_delegations;
        let last = kernel
            .replay_entries(&tail, Some(base.event.hlc.clone()))?
            .unwrap_or_else(|| base.event.hlc.clone());
        kernel.check_consistency()?;
        kernel.clock.advance_past(&last);
        kernel.log = EvidenceLog::continuing_from(base, tail);
        Ok(kernel)
    }
}

/// Version of [`Snapshot`]'s own fields.
const SNAPSHOT_FORMAT: u32 = 1;

/// A kernel's state after one of its log entries, so that a later process can resume from it and
/// replay only the entries after it ([`KernelBuilder::resume_from_snapshot`]).
///
/// A snapshot is a cache, never a record: the log stays the state. A snapshot names the kernel
/// build that wrote it ([`Kernel::BUILD`]) and no other build reads it, it is authenticated with
/// a key derived from the kernel's key seed, and resuming from it checks it against the log
/// entry it follows. A caller that cannot resume from a snapshot replays the log.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Snapshot {
    /// The format of these fields.
    pub format: u32,
    /// [`Kernel::BUILD`] of the kernel that wrote it.
    pub build: String,
    /// The kernel.
    pub kernel: NodeId,
    /// Its episode.
    pub episode: String,
    /// Sequence number of the log entry the state follows.
    pub seq: u64,
    /// That entry's hash.
    pub entry_hash: String,
    /// The state, in the layout of the build that wrote it.
    pub state: serde_json::Value,
    /// HMAC-SHA256, in hex, over the canonical JSON of the other fields.
    pub mac: String,
}

impl Snapshot {
    fn mac_under(&self, key: &[u8; 32]) -> Result<String, KernelError> {
        let mut fields = serde_json::to_value(self)?;
        if let Some(fields) = fields.as_object_mut() {
            fields.remove("mac");
        }
        let signed = evidence::canonical_json(&fields)?;
        Ok(hex::encode(evidence::hmac_sha256(key, signed.as_bytes())))
    }

    /// The canonical JSON of its state, for comparing two snapshots of one log.
    ///
    /// # Errors
    /// Fails if the state cannot be serialized.
    pub fn state_json(&self) -> Result<String, KernelError> {
        evidence::canonical_json(&self.state)
    }
}

#[derive(Serialize)]
struct SnapshotStateRef<'a> {
    graph: &'a Graph,
    endorsements: &'a Endorsements,
    holdings: &'a BTreeMap<NodeId, BTreeSet<NodeId>>,
    revoked: &'a BTreeSet<NodeId>,
    authority: &'a BTreeMap<NodeId, Authority>,
    revoked_delegations: &'a BTreeSet<String>,
}

#[derive(Deserialize)]
struct SnapshotState {
    graph: Graph,
    endorsements: Endorsements,
    holdings: BTreeMap<NodeId, BTreeSet<NodeId>>,
    revoked: BTreeSet<NodeId>,
    authority: BTreeMap<NodeId, Authority>,
    revoked_delegations: BTreeSet<String>,
}
