//! The broker end to end, against mock GitHub and OpenBao servers and a real guard session:
//! credentials issued only to clean agents, revoked with their derivation closure when the
//! session is fenced, verified by probes, and receipts that verify offline.

#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

mod support;

use std::time::Duration;

use sanitaire_broker::{Broker, IssueRequest, receipt};
use sanitaire_guard::ops;
use sanitaire_schema::EventBody;
use support::Fixture;

const SESSION: &str = "5f0c1e9a-7b2d-4c8e-9a1f-3e5d7c9b1a20";

fn broker(fixture: &Fixture) -> Broker {
    Broker::open(&fixture.env).unwrap().expect("broker.toml")
}

fn issue(
    fixture: &Fixture,
    credential: &str,
    parent: Option<&str>,
) -> Result<sanitaire_broker::Issued, String> {
    broker(fixture).issue(&IssueRequest {
        credential: credential.to_owned(),
        session: SESSION.to_owned(),
        holder: None,
        parent: parent.map(str::to_owned),
        delegation: None,
    })
}

fn receipts(fixture: &Fixture) -> Vec<receipt::Bundle> {
    let dir = fixture.env.state.join("broker/receipts");
    let mut paths: Vec<_> = std::fs::read_dir(&dir)
        .map(|entries| {
            entries
                .filter_map(Result::ok)
                .map(|entry| entry.path())
                .collect()
        })
        .unwrap_or_default();
    paths.sort();
    paths
        .iter()
        .map(|path| serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap())
        .collect()
}

#[test]
fn a_clean_session_gets_a_scoped_token_and_exposure_revokes_it_with_proof() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    let issued = issue(&fixture, "shop-push", None).unwrap();
    assert!(issued.secret.starts_with("ghs_"));
    let grant = &issued.grant;
    assert_eq!(grant.holder, format!("agent://claude-code/{SESSION}"));
    assert_eq!(grant.baseline.as_ref().unwrap().sight, "live");
    // GitHub saw exactly the configured scope, and the token is kept only sealed.
    let created = fixture
        .github
        .server
        .requests()
        .into_iter()
        .find(|request| request.method == "POST")
        .unwrap();
    assert_eq!(
        created.json()["permissions"],
        serde_json::json!({ "contents": "write", "pull_requests": "write" })
    );
    assert_eq!(created.json()["repositories"], serde_json::json!(["shop"]));
    let stored = std::fs::read_to_string(
        fixture
            .env
            .state
            .join(format!("broker/grants/{}.json", grant.id)),
    )
    .unwrap();
    assert!(
        !stored.contains(issued.secret.as_str()),
        "the secret is never stored in the clear"
    );
    assert!(stored.contains("\"sealed\""));

    // The session's log records the grant as held, derived from the configured credential.
    let log = ops::log(&fixture.env, SESSION).unwrap();
    assert!(log.iter().any(|entry| matches!(&entry.event.body,
        EventBody::EdgeRecorded { from, to, .. } if from.0 == "credential://broker/shop-push" && to.0 == grant.node)));

    // Reading a web page exposes the session; the hook revokes the token and proves it.
    let rendered = fixture.read_web(SESSION);
    assert!(
        rendered
            .stdout
            .contains("revoked 1 credential this session held"),
        "{rendered:?}"
    );
    assert_eq!(fixture.github.live_tokens(), 0);
    let grant = broker(&fixture).store().grant(&grant.id).unwrap().unwrap();
    assert!(grant.verified(), "{grant:?}");
    assert!(
        grant.sealed.is_none(),
        "a verified revocation erases the kept secret"
    );
    assert!(!fixture.env.store().has_queued_revocations(SESSION));

    // The receipt verifies offline against the guard's key, and tampering shows.
    let bundles = receipts(&fixture);
    assert_eq!(bundles.len(), 1);
    let key = fixture.checkpoint_key(SESSION);
    let verification = receipt::verify(&bundles[0], Some(&key));
    assert!(verification.complete(), "{verification:?}");
    assert_eq!(verification.revocations.len(), 1);
    assert!(
        verification.revocations[0]
            .verified_by
            .as_ref()
            .unwrap()
            .1
            .starts_with("401")
    );
    assert_eq!(
        verification.fenced,
        vec![format!("agent://claude-code/{SESSION}")]
    );

    let mut forged = bundles[0].clone();
    for entry in &mut forged.entries {
        if let EventBody::RevocationProbed { observed, .. } = &mut entry.event.body {
            *observed = "200".to_owned();
        }
    }
    assert!(!receipt::verify(&forged, Some(&key)).valid());
    let mut truncated = bundles[0].clone();
    truncated.entries.pop();
    assert!(!receipt::verify(&truncated, Some(&key)).valid());
    // Only the guard's whole key counts as a pin: not another key, not the key's identifier, and
    // not nothing.
    assert!(!receipt::verify(&bundles[0], Some(&"00".repeat(32))).valid());
    assert!(!receipt::verify(&bundles[0], Some(&verification.key_id)).valid());
    assert!(!receipt::verify(&bundles[0], None).valid());
}

#[test]
fn an_exposed_session_gets_nothing() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    fixture.read_web(SESSION);
    let error = issue(&fixture, "shop-push", None).unwrap_err();
    assert!(error.contains("never issued to an exposed"), "{error}");
    assert_eq!(
        fixture.github.server.count("POST", "/app/"),
        0,
        "nothing was minted"
    );
}

#[test]
fn derived_credentials_are_revoked_with_their_parent_even_where_the_backend_would_not() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    let parent = issue(&fixture, "shop-push", None).unwrap().grant;
    let child = issue(&fixture, "shop-read", Some(&parent.id))
        .unwrap()
        .grant;
    assert_eq!(child.parent.as_deref(), Some(parent.id.as_str()));
    assert!(
        child.expires_ms <= parent.expires_ms + 60_000,
        "a child does not outlive its parent"
    );
    // A child may not ask for more than its parent has.
    let error = issue(&fixture, "shop-admin", Some(&parent.id)).unwrap_err();
    assert!(error.contains("exceeds the parent"), "{error}");
    assert_eq!(fixture.github.live_tokens(), 2);

    fixture.read_web(SESSION);
    assert_eq!(
        fixture.github.live_tokens(),
        0,
        "GitHub has no hierarchy: both were revoked one by one"
    );
    let store = broker(&fixture).store().clone();
    let (parent, child) = (
        store.grant(&parent.id).unwrap().unwrap(),
        store.grant(&child.id).unwrap().unwrap(),
    );
    assert!(parent.verified() && child.verified());
    assert!(
        parent.revocation.unwrap().order < child.revocation.unwrap().order,
        "parents first"
    );

    let bundle = receipts(&fixture).pop().unwrap();
    let verification = receipt::verify(&bundle, Some(&fixture.checkpoint_key(SESSION)));
    assert!(verification.complete(), "{verification:?}");
    assert_eq!(
        verification.revocations[1].derived_from.as_deref(),
        Some(parent.node.as_str())
    );
    // Drop the child's revocation from the log, re-chain and re-sign: still caught, as an open
    // closure, even though everything else checks out.
    let entries: Vec<_> = bundle
        .entries
        .iter()
        .filter(|entry| !matches!(&entry.event.body,
            EventBody::RevocationRequested { credential, .. } | EventBody::RevocationProbed { credential, .. }
                if credential.0 == child.node))
        .cloned()
        .collect();
    let forged = receipt::Bundle {
        entries: rechain(entries),
        ..bundle
    };
    let verification = receipt::verify(&forged, None);
    assert!(
        verification
            .problems
            .iter()
            .any(|problem| problem.contains("INV-4")),
        "{verification:?}"
    );
}

/// Somebody may have pasted a token there.
#[test]
fn a_child_that_asks_for_too_much_is_refused_without_showing_what() {
    let fixture = Fixture::new();
    let path = fixture.env.state.join("broker.toml");
    let mut config = std::fs::read_to_string(&path).unwrap();
    config.push_str(
        r#"
[credentials.other-repository]
backend = "github"
repositories = ["pasted"]
permissions = { contents = "read" }

[credentials.other-policy]
backend = "bao"
policies = ["pasted"]
"#,
    );
    std::fs::write(&path, config).unwrap();
    fixture.start(SESSION);
    for (parent, child, field) in [
        ("shop-push", "other-repository", "repositories"),
        ("reports", "other-policy", "policies"),
    ] {
        let parent = issue(&fixture, parent, None).unwrap().grant;
        let error = issue(&fixture, child, Some(&parent.id)).unwrap_err();
        assert!(!error.contains("pasted"), "{error}");
        assert!(error.contains(field), "{error}");
    }
}

/// Recomputes sequence numbers and hashes, as a forger with the log (but not the key) could.
fn rechain(mut entries: Vec<sanitaire_schema::LogEntry>) -> Vec<sanitaire_schema::LogEntry> {
    let mut prev = "0".repeat(64);
    for (index, entry) in entries.iter_mut().enumerate() {
        entry.seq = index as u64 + 1;
        entry.prev_hash.clone_from(&prev);
        entry.entry_hash = sanitaire_kernel::evidence::entry_hash(&prev, &entry.event).unwrap();
        prev.clone_from(&entry.entry_hash);
    }
    entries
}

#[test]
fn openbao_tokens_are_revoked_by_accessor_without_keeping_the_secret() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    let issued = issue(&fixture, "reports", None).unwrap();
    assert!(issued.secret.starts_with("s."));
    assert!(
        issued.grant.sealed.is_none(),
        "nothing is kept: revocation goes by accessor"
    );
    assert!(issued.grant.handle["accessor"].is_string());
    let created = fixture
        .bao
        .server
        .requests()
        .into_iter()
        .find(|request| request.path == "/v1/auth/token/create/sanitaire")
        .unwrap()
        .json();
    assert_eq!(
        created["explicit_max_ttl"], "900s",
        "the holder cannot renew past the TTL"
    );
    assert_eq!(created["policies"], serde_json::json!(["reports-read"]));

    fixture.read_web(SESSION);
    assert_eq!(fixture.bao.live_tokens(), 0);
    assert_eq!(
        fixture
            .bao
            .server
            .count("POST", "/v1/auth/token/revoke-accessor"),
        1
    );
    let grant = broker(&fixture)
        .store()
        .grant(&issued.grant.id)
        .unwrap()
        .unwrap();
    assert!(grant.verified());
    let probe = &grant.revocation.unwrap().probes[0];
    assert_eq!(probe.observed, "400 invalid accessor");
}

#[test]
fn propagation_delay_is_measured_as_the_zombie_window() {
    let fixture = Fixture::new();
    fixture.github.state.lock().unwrap().lag = 2;
    fixture.start(SESSION);
    let grant = issue(&fixture, "shop-push", None).unwrap().grant;
    fixture.read_web(SESSION);
    let grant = broker(&fixture).store().grant(&grant.id).unwrap().unwrap();
    assert!(grant.verified(), "{grant:?}");
    let revocation = grant.revocation.as_ref().unwrap();
    assert_eq!(revocation.attempts, 3, "two probes still saw it live");
    assert!(
        grant.zombie_ms().unwrap() >= 250,
        "the window spans the backoff"
    );
    // Every probe is in the log, the live ones unverified.
    let probes: Vec<bool> = ops::log(&fixture.env, SESSION)
        .unwrap()
        .iter()
        .filter_map(|entry| match &entry.event.body {
            EventBody::RevocationProbed { verified, .. } => Some(*verified),
            _ => None,
        })
        .collect();
    assert_eq!(probes, [false, false, true]);
    let bundle = receipts(&fixture).pop().unwrap();
    let verification = receipt::verify(&bundle, Some(&fixture.checkpoint_key(SESSION)));
    assert!(verification.complete());
    assert!(verification.revocations[0].zombie_ms.unwrap() >= 250);
}

#[test]
fn a_revocation_no_probe_confirms_stays_pending_until_one_does() {
    let fixture = Fixture::new();
    fixture.github.state.lock().unwrap().ignore_revoke = true;
    fixture.start(SESSION);
    let grant = issue(&fixture, "shop-push", None).unwrap().grant;
    let rendered = fixture.read_web(SESSION);
    assert!(
        rendered.stdout.contains("STILL WORKING when last probed"),
        "{rendered:?}"
    );
    let store = broker(&fixture).store().clone();
    assert!(store.has_pending(SESSION));
    assert!(
        fixture.env.store().has_queued_revocations(SESSION),
        "still queued"
    );
    assert!(
        receipts(&fixture).is_empty(),
        "no receipt while anything is unverified"
    );
    assert!(!store.grant(&grant.id).unwrap().unwrap().verified());

    // Revocation finally takes effect at GitHub; a later run sees it dead.
    {
        let mut state = fixture.github.state.lock().unwrap();
        for token in state.tokens.values_mut() {
            token.revoked = true;
        }
    }
    std::thread::sleep(Duration::from_millis(600));
    let report = broker(&fixture).cascade(SESSION, Duration::from_secs(3));
    assert_eq!(report.verified.len(), 1, "{report:?}");
    assert_eq!(report.receipts.len(), 1);
    assert!(!store.has_pending(SESSION));
    assert!(!fixture.env.store().has_queued_revocations(SESSION));
}

#[test]
fn a_probe_that_cannot_see_a_live_credential_refuses_to_issue_it() {
    let fixture = Fixture::new();
    fixture.bao.state.lock().unwrap().blind_lookup = true;
    fixture.start(SESSION);
    let error = issue(&fixture, "reports", None).unwrap_err();
    assert!(error.contains("could never show it revoked"), "{error}");
    assert!(error.contains("it was revoked again"), "{error}");
    assert_eq!(fixture.bao.live_tokens(), 0);
    assert!(broker(&fixture).store().read_grants().0.is_empty());
}

#[test]
fn a_backend_granting_more_than_asked_is_undone() {
    let fixture = Fixture::new();
    fixture.github.state.lock().unwrap().grant_extra = true;
    fixture.start(SESSION);
    let error = issue(&fixture, "shop-push", None).unwrap_err();
    assert!(error.contains("granted more than asked"), "{error}");
    assert_eq!(fixture.github.live_tokens(), 0);
}

#[test]
fn a_static_secret_is_never_reported_revoked() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    let issued = issue(&fixture, "manifest", None).unwrap();
    assert!(!issued.grant.revocable);
    let rendered = fixture.read_web(SESSION);
    assert!(
        rendered
            .stdout
            .contains("cannot be revoked, rotate them yourself"),
        "{rendered:?}"
    );
    let bundle = receipts(&fixture).pop().unwrap();
    let verification = receipt::verify(&bundle, Some(&fixture.checkpoint_key(SESSION)));
    assert!(verification.valid(), "{verification:?}");
    assert!(
        !verification.complete(),
        "a static secret keeps the revocations incomplete"
    );
    assert_eq!(verification.unverified, vec![issued.grant.node]);
}

#[test]
fn an_operator_can_revoke_a_grant_without_fencing_the_session() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    let parent = issue(&fixture, "shop-push", None).unwrap().grant;
    let child = issue(&fixture, "shop-read", Some(&parent.id))
        .unwrap()
        .grant;
    let reports = broker(&fixture)
        .revoke(std::slice::from_ref(&parent.id), Duration::from_secs(3))
        .unwrap();
    assert_eq!(reports[0].verified.len(), 2, "{reports:?}");
    assert_eq!(fixture.github.live_tokens(), 0);
    let report = ops::report(&fixture.env, SESSION).unwrap();
    assert_eq!(report.compartment(), sanitaire_schema::Seiqr::Susceptible);
    let bundle = receipts(&fixture).pop().unwrap();
    let verification = receipt::verify(&bundle, Some(&fixture.checkpoint_key(SESSION)));
    assert!(verification.complete(), "{verification:?}");
    assert!(verification.fenced.is_empty());
    // The session is clean, so it can be issued a fresh credential.
    assert!(issue(&fixture, "shop-push", None).is_ok());
    let _ = child;
}

#[test]
fn credentials_the_broker_did_not_issue_are_left_for_the_user() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    let credentials = format!("{}/.aws/credentials", fixture.home);
    std::fs::create_dir_all(format!("{}/.aws", fixture.home)).unwrap();
    std::fs::write(&credentials, "[default]\n").unwrap();
    fixture.read_file(SESSION, &credentials);
    let rendered = fixture.read_web(SESSION);
    assert!(rendered.stdout.contains("Rotate them"), "{rendered:?}");
    assert!(!fixture.env.store().has_queued_revocations(SESSION));
    assert!(!fixture.env.state.join("broker/receipts").exists());
}

#[test]
fn sessions_without_broker_credentials_pay_nothing() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    let started = std::time::Instant::now();
    fixture.read_web(SESSION);
    assert!(started.elapsed() < Duration::from_secs(2));
    assert_eq!(fixture.github.server.requests().len(), 0);
    assert_eq!(fixture.bao.server.requests().len(), 0);
    assert!(
        !fixture.env.state.join("broker/lock").exists(),
        "the broker never even locked"
    );
}

#[test]
fn a_revocation_stays_queued_until_its_proof_is_in_the_log() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    let grant = issue(&fixture, "shop-push", None).unwrap().grant;
    // Exposed, with the revocation queued but nothing run yet.
    fixture.read_web_with(SESSION, &sanitaire_guard::NoRevoker);
    assert!(fixture.env.store().has_queued_revocations(SESSION));
    // The session cannot be opened, so the proof cannot be recorded.
    let state = fixture
        .env
        .store()
        .session_dir(SESSION)
        .join("session.json");
    let kept = std::fs::read(&state).unwrap();
    std::fs::write(&state, "{").unwrap();
    let report = broker(&fixture).cascade(SESSION, Duration::from_secs(3));
    assert_eq!(fixture.github.live_tokens(), 0, "revoked all the same");
    assert!(
        report
            .errors
            .iter()
            .any(|error| error.contains("recording what became of the revocations failed")),
        "{report:?}"
    );
    assert!(
        report
            .pending
            .iter()
            .any(|(_, why)| why.contains("not yet recorded")),
        "{report:?}"
    );
    assert!(
        fixture.env.store().has_queued_revocations(SESSION),
        "kept until the log shows it"
    );
    assert!(receipts(&fixture).is_empty());
    // Once the session can be opened again, the proof is recorded once and the receipt written.
    std::fs::write(&state, kept).unwrap();
    let report = broker(&fixture).cascade(SESSION, Duration::from_secs(3));
    assert!(
        report.pending.is_empty() && report.errors.is_empty(),
        "{report:?}"
    );
    assert_eq!(report.receipts.len(), 1, "{report:?}");
    assert!(!fixture.env.store().has_queued_revocations(SESSION));
    let verified = ops::log(&fixture.env, SESSION)
        .unwrap()
        .iter()
        .filter(|entry| matches!(&entry.event.body,
            EventBody::RevocationProbed { credential, verified: true, .. } if credential.0 == grant.node))
        .count();
    assert_eq!(verified, 1);
    let bundle = receipts(&fixture).pop().unwrap();
    assert!(receipt::verify(&bundle, Some(&fixture.checkpoint_key(SESSION))).complete());
}

#[test]
fn the_hook_does_not_wait_for_another_broker_process() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    issue(&fixture, "shop-push", None).unwrap();
    let busy = broker(&fixture).store().lock().unwrap();
    let started = std::time::Instant::now();
    fixture.read_web(SESSION);
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(
        fixture.github.live_tokens(),
        1,
        "left for whoever holds the lock"
    );
    assert!(fixture.env.store().has_queued_revocations(SESSION));
    drop(busy);
    let report = broker(&fixture).cascade(SESSION, Duration::from_secs(3));
    assert_eq!(report.verified.len(), 1, "{report:?}");
    assert_eq!(fixture.github.live_tokens(), 0);
}

#[test]
fn a_github_credential_cannot_be_derived_once_it_would_outlive_its_parent() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    let mut parent = issue(&fixture, "shop-push", None).unwrap().grant;
    // Ten minutes into the parent's hour, a fresh GitHub token would outlive it by ten.
    parent.expires_ms -= 600_000;
    broker(&fixture).store().save(&parent).unwrap();
    let error = issue(&fixture, "shop-read", Some(&parent.id)).unwrap_err();
    assert!(error.contains("outliving it"), "{error}");
    assert_eq!(
        fixture.github.live_tokens(),
        1,
        "nothing was minted for the child"
    );
}

/// OpenBao keeps the names of policies in lower case, so it grants another one than was asked for.
#[test]
fn a_policy_with_capitals_is_refused_before_openbao_is_asked() {
    let fixture = Fixture::new();
    let path = fixture.env.state.join("broker.toml");
    let config = std::fs::read_to_string(&path).unwrap();
    for name in ["Reports-Read", "ROOT"] {
        let odd = config.replace("[\"reports-read\"]", &format!("[\"{name}\"]"));
        assert_ne!(odd, config);
        std::fs::write(&path, odd).unwrap();
        fixture.start(SESSION);
        let error = broker(&fixture)
            .issue(&IssueRequest {
                credential: "reports".to_owned(),
                session: SESSION.to_owned(),
                holder: None,
                parent: None,
                delegation: None,
            })
            .unwrap_err();
        assert!(error.contains("lower case"), "{error}");
        assert!(fixture.bao.state.lock().unwrap().tokens.is_empty());
    }
}
