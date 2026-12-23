//! Deterministic fixtures: one document per top-level wire type and per event variant.
//!
//! They drive the cross-language round-trip tests (Rust ↔ JSON Schema ↔ Pydantic ↔ TypeScript)
//! and double as a worked example of the semantics: a Clinejection-style outbreak in which a
//! triage bot reads a poisoned issue and a release agent then asks for the npm publish token.

use std::collections::BTreeMap;

use crate::{
    ApiRequest, ApiResponse, Argument, Checkpoint, ClockConfig, Confidentiality, EdgeKind,
    Endorsement, Event, EventBody, EventId, GateAction, GateRequest, Grant, Hlc, Integrity,
    KernelConfig, Label, LogEntry, NodeId, NodeKind, Outcome, Receipt, Rung, Seiqr, SpecVersion,
    Unproven, Verdict,
};

const EPISODE: &str = "ep-2026-11-14-clinejection-replay";
const T0_MS: u64 = 1_794_000_000_000;
const HASH_A: &str = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";
const HASH_B: &str = "60303ae22b998861bce3b28f33eec1be758a213c86c93c076dbe9f558c11c752";

const KERNEL: &str = "spiffe://example.org/sanitaire/kernel";
const PRINCIPAL: &str = "spiffe://example.org/principal/maintainer";
const TRIAGE_BOT: &str = "spiffe://example.org/agent/triage-bot";
const RELEASE_AGENT: &str = "spiffe://example.org/agent/release-agent";
const SUMMARIZER: &str = "spiffe://example.org/agent/summarizer";
const POISONED_ISSUE: &str = "feed://github.com/example/cli/issues/4417";
const NPM_TOKEN: &str = "credential://npm/publish-token";
const CACHE_TOKEN: &str = "credential://github/actions-cache-token";
const CI_GRANT: &str = "grant://github/oidc-ci";

fn node(id: &str) -> NodeId {
    NodeId(id.to_owned())
}

fn event_id(n: u32) -> EventId {
    EventId(format!("evt-{n:04}"))
}

fn hlc(offset_ms: u64, logical: u32) -> Hlc {
    Hlc {
        wall_ms: T0_MS + offset_ms,
        logical,
        node: "kernel@triage-runner".to_owned(),
    }
}

fn untrusted(origins: &[&str]) -> Label {
    Label {
        integrity: Integrity::Untrusted,
        confidentiality: Confidentiality::Public,
        origins: origins.iter().map(|origin| node(origin)).collect(),
        endorsements: Vec::new(),
    }
}

fn event(n: u32, actor: &str, body: EventBody) -> Event {
    Event {
        spec: SpecVersion::V0_1,
        id: event_id(n),
        episode: EPISODE.to_owned(),
        hlc: hlc(u64::from(n) * 1_000, 0),
        actor: node(actor),
        body,
    }
}

/// One event per [`EventBody`] variant, in causal order.
#[must_use]
pub fn events() -> Vec<(&'static str, Event)> {
    vec![
        (
            "event.node_registered",
            event(
                1,
                KERNEL,
                EventBody::NodeRegistered {
                    node: node(TRIAGE_BOT),
                    kind: NodeKind::Agent,
                    sensitivity: None,
                    criticality: Some(2),
                },
            ),
        ),
        (
            "event.edge_recorded",
            event(
                2,
                KERNEL,
                EventBody::EdgeRecorded {
                    from: node(POISONED_ISSUE),
                    to: node(TRIAGE_BOT),
                    kind: EdgeKind::Reads,
                    label: untrusted(&[POISONED_ISSUE]),
                },
            ),
        ),
        (
            "event.state_changed",
            event(
                3,
                KERNEL,
                EventBody::StateChanged {
                    node: node(TRIAGE_BOT),
                    from: Seiqr::Susceptible,
                    to: Seiqr::Exposed,
                    reason: "read untrusted feed".to_owned(),
                    evidence: vec![event_id(2)],
                },
            ),
        ),
        (
            "event.decision",
            event(
                4,
                KERNEL,
                EventBody::Decision {
                    subject: node(RELEASE_AGENT),
                    action: "credential.request".to_owned(),
                    resource: Some(node(NPM_TOKEN)),
                    verdict: Verdict::Deny,
                    policy: "fence.sensitive-credential".to_owned(),
                    reasons: vec![
                        format!("subject is exposed (origin: {POISONED_ISSUE})"),
                        "credential sensitivity is high".to_owned(),
                    ],
                    argument_labels: BTreeMap::from([(
                        "purpose".to_owned(),
                        untrusted(&[POISONED_ISSUE]),
                    )]),
                },
            ),
        ),
        (
            "event.endorsement_granted",
            event(
                5,
                KERNEL,
                EventBody::EndorsementGranted {
                    value: "issue#4417.body:version".to_owned(),
                    endorsement: Endorsement {
                        id: "end-0001".to_owned(),
                        sink: "tool://npm/publish".to_owned(),
                        validator: "semver".to_owned(),
                        fields: vec!["version".to_owned()],
                        expires: hlc(3_600_000, 0),
                    },
                    approved_by: None,
                },
            ),
        ),
        (
            "event.containment_action",
            event(
                6,
                KERNEL,
                EventBody::ContainmentAction {
                    target: node(TRIAGE_BOT),
                    rung: Rung::EgressDeny,
                    actuator: "docker".to_owned(),
                    outcome: Outcome::Succeeded,
                    detail: Some("network disconnected from sandbox sbx-triage-01".to_owned()),
                },
            ),
        ),
        (
            "event.revocation_requested",
            event(
                7,
                KERNEL,
                EventBody::RevocationRequested {
                    credential: node(CACHE_TOKEN),
                    derived_from: Some(node(CI_GRANT)),
                    order: 1,
                    backend: "github-app".to_owned(),
                    cause: Some(event_id(3)),
                },
            ),
        ),
        (
            "event.revocation_probed",
            event(
                8,
                KERNEL,
                EventBody::RevocationProbed {
                    credential: node(CACHE_TOKEN),
                    probe: "GET https://api.github.com/installation/repositories".to_owned(),
                    observed: "401 Bad credentials".to_owned(),
                    verified: true,
                    live: false,
                    expires_ms: Some(T0_MS + 3_600_000),
                    asked_ms: Some(T0_MS),
                },
            ),
        ),
        (
            "event.released",
            event(
                9,
                KERNEL,
                EventBody::Released {
                    node: node(TRIAGE_BOT),
                    criteria: vec![
                        "memory purged of exposed writes".to_owned(),
                        "sandbox re-created from a clean image".to_owned(),
                        "watch window elapsed without relapse".to_owned(),
                    ],
                    approved_by: Some(node(PRINCIPAL)),
                },
            ),
        ),
        (
            "event.delegated",
            event(
                10,
                KERNEL,
                EventBody::Delegated {
                    principal: node(PRINCIPAL),
                    delegator: node(TRIAGE_BOT),
                    actor: node(RELEASE_AGENT),
                    grants: vec![Grant {
                        action: "request_credential".to_owned(),
                        resource: "credential://npm/*".to_owned(),
                    }],
                    bindings: Vec::new(),
                    expires_ms: T0_MS + 3_600_000,
                    depth_left: 0,
                    revocation_ids: vec![HASH_A.repeat(2), HASH_B.repeat(2)],
                },
            ),
        ),
        (
            "event.delegation_revoked",
            event(
                11,
                KERNEL,
                EventBody::DelegationRevoked {
                    revocation_id: HASH_B.repeat(2),
                    reason: format!("{RELEASE_AGENT} was quarantined"),
                },
            ),
        ),
        (
            "event.revocation_closed",
            event(
                12,
                KERNEL,
                EventBody::RevocationClosed {
                    credential: node(NPM_TOKEN),
                    outcome: Unproven::CannotRevoke,
                    expires_ms: None,
                    asked_ms: None,
                    detail: "a static secret: rotate it at its issuer".to_owned(),
                },
            ),
        ),
    ]
}

fn checkpoint() -> Checkpoint {
    Checkpoint {
        seq: 9,
        entry_hash: HASH_B.to_owned(),
        key_id: "ed25519:4f2a9c1e".to_owned(),
        signature: format!("{HASH_A}{HASH_B}"),
        hlc: hlc(10_000, 0),
    }
}

fn log_entry() -> LogEntry {
    LogEntry {
        seq: 4,
        prev_hash: HASH_A.to_owned(),
        entry_hash: HASH_B.to_owned(),
        event: event(
            4,
            KERNEL,
            EventBody::StateChanged {
                node: node(RELEASE_AGENT),
                from: Seiqr::Exposed,
                to: Seiqr::Infected,
                reason: "exposed subject requested a high-sensitivity credential".to_owned(),
                evidence: vec![event_id(3), event_id(4)],
            },
        ),
    }
}

fn receipt() -> Receipt {
    Receipt {
        incident: "inc-0001".to_owned(),
        patient_zero: Some(node(TRIAGE_BOT)),
        exposed: vec![node(RELEASE_AGENT), node(SUMMARIZER), node(TRIAGE_BOT)],
        cut: vec![node(RELEASE_AGENT), node(TRIAGE_BOT)],
        actions: vec![event_id(6)],
        probes: vec![event_id(8)],
        policy_hash: format!("sha256:{HASH_A}"),
        checkpoint: checkpoint(),
    }
}

fn kernel_config() -> KernelConfig {
    KernelConfig {
        kernel: node(KERNEL),
        episode: EPISODE.to_owned(),
        clock: ClockConfig::Manual {
            start_ms: T0_MS,
            step_ms: 1,
        },
        key_seed: Some("00".repeat(32)),
        policies: String::new(),
        trusted_kernels: Vec::new(),
        trust_domains: std::collections::BTreeMap::new(),
    }
}

fn decide_request() -> ApiRequest {
    ApiRequest::Decide {
        request: GateRequest {
            subject: node(RELEASE_AGENT),
            action: GateAction::RequestCredential,
            resource: node(NPM_TOKEN),
            arguments: BTreeMap::from([(
                "scope".to_owned(),
                Argument {
                    value: Some(format!("sha256:{HASH_A}")),
                    data: None,
                    label: untrusted(&[POISONED_ISSUE]),
                },
            )]),
            recipient: None,
        },
    }
}

fn decision_response() -> ApiResponse {
    let events = events()
        .into_iter()
        .filter(|(name, _)| *name == "event.decision")
        .map(|(_, event)| event)
        .collect::<Vec<_>>();
    ApiResponse::Decision {
        verdict: Verdict::Deny,
        policy: "exposed-coarse-fence".to_owned(),
        reasons: vec!["fence".to_owned()],
        events,
    }
}

/// Every fixture as `(file stem, JSON value)`, in a stable order.
///
/// # Errors
/// Returns an error if a fixture cannot be serialized (never expected in practice).
pub fn all() -> Result<Vec<(&'static str, serde_json::Value)>, serde_json::Error> {
    let mut fixtures = Vec::new();
    for (name, event) in events() {
        fixtures.push((name, serde_json::to_value(event)?));
    }
    fixtures.push(("log_entry", serde_json::to_value(log_entry())?));
    fixtures.push(("checkpoint", serde_json::to_value(checkpoint())?));
    fixtures.push(("receipt", serde_json::to_value(receipt())?));
    fixtures.push(("kernel_config", serde_json::to_value(kernel_config())?));
    fixtures.push((
        "api_request.decide",
        serde_json::to_value(decide_request())?,
    ));
    fixtures.push((
        "api_response.decision",
        serde_json::to_value(decision_response())?,
    ));
    Ok(fixtures)
}
